use super::*;

#[test]
fn dockerd_arguments_place_exec_root_and_pidfile_outside_workspace_docker_mount() {
    let args = dockerd_arguments();
    assert!(args.contains(&format!("--exec-root={DOCKER_EXEC_ROOT_PATH}")));
    assert!(args.contains(&format!("--pidfile={DOCKER_PIDFILE_PATH}")));
    for arg in &args {
        assert!(
            !arg.starts_with("--exec-root=/run/codewire/docker/")
                && arg != "--exec-root=/run/codewire/docker",
            "exec-root must not live inside workspace-mounted DOCKER_RUNTIME_PATH: {arg}"
        );
        assert!(
            !arg.starts_with("--pidfile=/run/codewire/docker/"),
            "pidfile must not live inside workspace-mounted DOCKER_RUNTIME_PATH: {arg}"
        );
    }

    let plan = crate::guest::tests::test_workspace_plan();
    let config: serde_json::Value =
        serde_json::from_slice(&crate::guest::oci_config::workspace_oci_config(&plan).unwrap())
            .unwrap();
    for mount in config["mounts"].as_array().unwrap() {
        let source = mount["source"].as_str().unwrap_or_default();
        assert!(
            source != DOCKER_EXEC_ROOT_PATH
                && !source.starts_with(&format!("{DOCKER_EXEC_ROOT_PATH}/")),
            "workspace OCI container must never mount DOCKER_EXEC_ROOT_PATH: {mount}"
        );
    }
}

#[test]
fn boundary_check_rejects_outer_init_and_proc_root_escape() {
    let temp = tempfile::tempdir().unwrap();
    let docker_root = temp.path().join("docker-root");
    let outer_root = temp.path().join("outer-guest");
    fs::create_dir_all(docker_root.join("proc/1")).unwrap();
    fs::create_dir_all(docker_root.join("workspace")).unwrap();
    fs::create_dir_all(outer_root.join("state")).unwrap();
    fs::write(outer_root.join("dev-vda-placeholder"), b"seed").unwrap();

    // Case 1: /proc/1/comm is outer guest `init` rather than `docker-init`.
    fs::write(docker_root.join("proc/1/comm"), "init\n").unwrap();
    std::os::unix::fs::symlink(&docker_root, docker_root.join("proc/1/root")).unwrap();
    let err = ensure_docker_host_mount_confined(&docker_root).unwrap_err();
    assert!(
        err.to_string().contains("expected \"docker-init\""),
        "unexpected error: {err:#}"
    );

    // Case 2: comm is `docker-init`, but `/proc/1/root` resolves to outer guest rootfs
    // exposing `/state` (the exact `/proc/1/root` chroot escape from #8582).
    fs::write(docker_root.join("proc/1/comm"), "docker-init\n").unwrap();
    fs::remove_file(docker_root.join("proc/1/root")).unwrap();
    std::os::unix::fs::symlink(&outer_root, docker_root.join("proc/1/root")).unwrap();
    let err = ensure_docker_host_mount_confined(&docker_root).unwrap_err();
    assert!(
        err.to_string().contains("escaped private Docker root"),
        "unexpected error: {err:#}"
    );

    // Case 3: `/proc/1` is `docker-init` and `/proc/1/root` stays confined to `docker_root`.
    fs::remove_file(docker_root.join("proc/1/root")).unwrap();
    std::os::unix::fs::symlink(&docker_root, docker_root.join("proc/1/root")).unwrap();
    ensure_docker_host_mount_confined(&docker_root).unwrap();
}

/// Runs `f` in a forked single-threaded child that enters an unprivileged user
/// namespace (`CLONE_NEWUSER`) so `CLONE_NEWPID | CLONE_NEWNS` and `mount("proc")`
/// execute against the real Linux kernel without root. Returns `Ok(None)` only
/// when the host kernel disables unprivileged user namespaces.
fn run_in_unprivileged_userns<F>(f: F) -> Option<i32>
where
    F: FnOnce() -> i32,
{
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let (mut probe_read, mut probe_write) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .map(|(r, w)| (File::from(r), File::from(w)))
            .unwrap();

    // SAFETY: Forking a short-lived test child that never unwinds into the test
    // harness and terminates exclusively with libc::_exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork test child failed");
    if pid == 0 {
        drop(probe_read);
        // SAFETY: Single-threaded forked test child entering CLONE_NEWUSER.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == -1 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM);
            let _ = probe_write.write_all(&err.to_le_bytes());
            unsafe { libc::_exit(0) };
        }
        let _ = fs::write("/proc/self/setgroups", "deny");
        if fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).is_err()
            || fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).is_err()
        {
            let _ = probe_write.write_all(&libc::EPERM.to_le_bytes());
            unsafe { libc::_exit(0) };
        }
        drop(probe_write);
        let code = f();
        unsafe { libc::_exit(code) };
    }

    drop(probe_write);
    let mut skip_buf = [0_u8; 4];
    let skipped = probe_read.read(&mut skip_buf).unwrap() == 4;
    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on our own forked child `pid`.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    if skipped {
        let errno = i32::from_le_bytes(skip_buf);
        assert!(
            matches!(
                errno,
                libc::EPERM | libc::EACCES | libc::EINVAL | libc::ENOSPC
            ),
            "unexpected CLONE_NEWUSER errno: {errno}"
        );
        return None;
    }
    Some(exit_code_from_wait_status(status))
}

/// Prepares `docker_root` inside the private mount namespace by bind-mounting
/// host `/usr` (plus `/bin`, `/lib`, `/lib64` links/mounts) and `/dev/null`,
/// mirroring `prepare_docker_root` without copying binaries.
fn mount_minimal_sh_root_in_userns(docker_root: &Path) {
    // Enter a private mount namespace before staging bind mounts so nothing leaks
    // if the test aborts early, and `TemporaryDirectory` unlinks cleanly in the parent.
    unsafe {
        assert_eq!(libc::unshare(libc::CLONE_NEWNS), 0);
        assert_eq!(
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ),
            0
        );
    }

    for dir in ["proc", "workspace", "run", "dev"] {
        fs::create_dir_all(docker_root.join(dir)).unwrap();
    }
    let dev_null = docker_root.join("dev/null");
    fs::File::create(&dev_null).unwrap();
    let dev_null_c = CString::new(dev_null.as_os_str().as_bytes()).unwrap();
    unsafe {
        assert_eq!(
            libc::mount(
                c"/dev/null".as_ptr(),
                dev_null_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ),
            0
        );
    }

    for entry in ["usr", "bin", "lib", "lib64"] {
        let host_path = Path::new("/").join(entry);
        let Ok(meta) = fs::symlink_metadata(&host_path) else {
            continue;
        };
        let target = docker_root.join(entry);
        if meta.file_type().is_symlink() {
            let link = fs::read_link(&host_path).unwrap();
            std::os::unix::fs::symlink(link, &target).unwrap();
        } else if meta.file_type().is_dir() {
            fs::create_dir_all(&target).unwrap();
            let src_c = CString::new(host_path.as_os_str().as_bytes()).unwrap();
            let dst_c = CString::new(target.as_os_str().as_bytes()).unwrap();
            unsafe {
                assert_eq!(
                    libc::mount(
                        src_c.as_ptr(),
                        dst_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    ),
                    0
                );
            }
        }
    }
}

#[test]
fn kernel_docker_namespace_isolates_proc_pid1_root_and_forwards_sigterm() {
    let temp = tempfile::tempdir().unwrap();
    let outer_secret = temp.path().join("state");
    fs::create_dir_all(&outer_secret).unwrap();
    fs::write(outer_secret.join("seed"), b"secret").unwrap();

    let docker_root = temp.path().join("docker-root");
    fs::create_dir_all(docker_root.join("workspace")).unwrap();
    fs::create_dir_all(docker_root.join("run")).unwrap();
    fs::write(docker_root.join("workspace/marker"), b"inside").unwrap();

    let script = r#"
set -eu
[ "$$" -eq 2 ]
[ "$(cat /proc/1/comm)" = "docker-init" ]
[ -f /proc/2/root/workspace/marker ]
[ ! -e /proc/2/root/state ]
[ ! -e /proc/1/root/state ]
[ ! -e /state ]
trap 'echo term-ok > /run/stopped; exit 0' TERM
echo ready > /run/ready
while :; do :; done
"#;

    let ready_host_path = docker_root.join("run/ready");
    let stopped_host_path = docker_root.join("run/stopped");
    let root_for_child = docker_root.clone();

    let result = run_in_unprivileged_userns(move || {
        mount_minimal_sh_root_in_userns(&root_for_child);
        let supervisor_pid = unsafe { libc::getpid() };
        let killer = unsafe { libc::fork() };
        assert!(killer >= 0);
        if killer == 0 {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !ready_host_path.exists() {
                if Instant::now() >= deadline {
                    unsafe { libc::_exit(90) };
                }
                thread::sleep(Duration::from_millis(10));
            }
            unsafe {
                libc::kill(supervisor_pid, libc::SIGTERM);
                libc::_exit(0);
            }
        }

        let cfg = DockerNamespaceConfig {
            root_path: root_for_child,
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), script.to_owned()],
            envs: vec![("PATH".to_owned(), "/bin:/usr/bin".to_owned())],
            root_switch: RootSwitchMode::PrivateChroot,
            activation_fd: None,
            ready_path: None,
        };
        let code = run_docker_namespace_supervisor(&cfg).unwrap();
        if code != 0 {
            unsafe {
                libc::kill(killer, libc::SIGKILL);
            }
        }
        let mut killer_status = 0;
        unsafe {
            libc::waitpid(killer, &mut killer_status, 0);
        }
        if code == 0 && exit_code_from_wait_status(killer_status) != 0 {
            return 91;
        }
        code
    });

    if let Some(code) = result {
        assert_eq!(
            code, 0,
            "Docker namespace supervisor should exit 0 on SIGTERM"
        );
        assert_eq!(
            fs::read_to_string(&stopped_host_path).unwrap().trim(),
            "term-ok"
        );
    }
}

#[test]
fn kernel_docker_namespace_propagates_sigkill_of_daemon_pid2_like_crash_dockerd() {
    let temp = tempfile::tempdir().unwrap();
    let docker_root = temp.path().join("docker-root");
    fs::create_dir_all(&docker_root).unwrap();

    let script = r#"
set -eu
[ "$$" -eq 2 ]
( sleep 0.05; kill -9 2 ) &
while :; do :; done
"#;

    let result = run_in_unprivileged_userns(move || {
        mount_minimal_sh_root_in_userns(&docker_root);
        let cfg = DockerNamespaceConfig {
            root_path: docker_root,
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), script.to_owned()],
            envs: vec![("PATH".to_owned(), "/bin:/usr/bin".to_owned())],
            root_switch: RootSwitchMode::PrivateChroot,
            activation_fd: None,
            ready_path: None,
        };
        run_docker_namespace_supervisor(&cfg).unwrap()
    });

    if let Some(code) = result {
        assert_eq!(
            code,
            128 + libc::SIGKILL,
            "SIGKILL of daemon PID 2 must terminate namespace supervisor with 137"
        );
    }
}

#[test]
fn kernel_docker_namespace_socket_activation_defers_spawn_until_first_connect() {
    let temp = tempfile::tempdir().unwrap();
    let docker_root = temp.path().join("docker-root");
    fs::create_dir_all(docker_root.join("run")).unwrap();
    let sock_path = temp.path().join("docker.sock");
    let activated_marker = docker_root.join("run/activated");
    let marker_for_check = activated_marker.clone();
    let sock_for_client = sock_path.clone();

    let script = r#"
set -eu
[ "$$" -eq 2 ]
[ "${LISTEN_FDS:-}" = "1" ]
[ "${LISTEN_PID:-}" = "2" ]
[ -e /proc/self/fd/3 ]
echo activated > /run/activated
exit 0
"#;

    let result = run_in_unprivileged_userns(move || {
        mount_minimal_sh_root_in_userns(&docker_root);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let fd = listener.as_raw_fd();
        let client = unsafe { libc::fork() };
        assert!(client >= 0);
        if client == 0 {
            drop(listener);
            // Give docker-init a moment to enter poll() before connecting.
            thread::sleep(Duration::from_millis(50));
            let _ = UnixStream::connect(&sock_for_client);
            unsafe { libc::_exit(0) };
        }
        let cfg = DockerNamespaceConfig {
            root_path: docker_root,
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), script.to_owned()],
            envs: vec![("PATH".to_owned(), "/bin:/usr/bin".to_owned())],
            root_switch: RootSwitchMode::PrivateChroot,
            activation_fd: Some(fd),
            ready_path: None,
        };
        // `run_docker_namespace_supervisor` closes `fd` in the parent after fork.
        let code = run_docker_namespace_supervisor(&cfg).unwrap();
        std::mem::forget(listener);
        let mut client_status = 0;
        unsafe {
            libc::waitpid(client, &mut client_status, 0);
        }
        code
    });

    if let Some(code) = result {
        assert_eq!(code, 0, "socket-activated daemon should run and exit 0");
        assert_eq!(
            fs::read_to_string(&marker_for_check).unwrap().trim(),
            "activated"
        );
    }
}

#[test]
fn kernel_docker_namespace_socket_activation_exits_cleanly_on_sigterm_without_spawning() {
    let temp = tempfile::tempdir().unwrap();
    let docker_root = temp.path().join("docker-root");
    fs::create_dir_all(docker_root.join("run")).unwrap();
    let sock_path = temp.path().join("docker.sock");
    let marker = docker_root.join("run/should-not-exist");
    let marker_check = marker.clone();

    let result = run_in_unprivileged_userns(move || {
        mount_minimal_sh_root_in_userns(&docker_root);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let fd = listener.as_raw_fd();
        let supervisor_pid = unsafe { libc::getpid() };
        let killer = unsafe { libc::fork() };
        assert!(killer >= 0);
        if killer == 0 {
            drop(listener);
            thread::sleep(Duration::from_millis(50));
            unsafe {
                libc::kill(supervisor_pid, libc::SIGTERM);
                libc::_exit(0);
            }
        }
        let cfg = DockerNamespaceConfig {
            root_path: docker_root,
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".to_owned(),
                "echo spawned > /run/should-not-exist".to_owned(),
            ],
            envs: vec![("PATH".to_owned(), "/bin:/usr/bin".to_owned())],
            root_switch: RootSwitchMode::PrivateChroot,
            activation_fd: Some(fd),
            ready_path: None,
        };
        let code = run_docker_namespace_supervisor(&cfg).unwrap();
        std::mem::forget(listener);
        let mut killer_status = 0;
        unsafe {
            libc::waitpid(killer, &mut killer_status, 0);
        }
        code
    });

    if let Some(code) = result {
        assert_eq!(
            code, 0,
            "idle socket-activated docker-init should exit 0 on SIGTERM"
        );
        assert!(
            !marker_check.exists(),
            "daemon must not be spawned when SIGTERM arrives before any client connects"
        );
    }
}
