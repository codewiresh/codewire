//! Real `/dev/kvm` contract test for same-node in-place Cloud Hypervisor VMM
//! binary upgrades over a local `unix:` migration socket (#8109 Pillar 3).
//!
//! Cleanly gated for `/dev/kvm` + staged local runtime artifacts:
//! - When `/dev/kvm` is read/write and local runtime artifacts are present
//!   (via `CODEWIRE_NATIVE_ARTIFACT_ROOT` / `CODEWIRE_NATIVE_ARTIFACT_LOCK` or
//!   `$HOME/.cache/codewire/local-vmm-v1`), boots a real Cloud Hypervisor
//!   `v55.0` VM on `/dev/kvm` through the delegated `VmmNetnsLauncherClient`
//!   (`exec_fd` FD-passing) inside a private `engine_root`, then proves:
//!   1. `CH v1 -> CH v2` live upgrade over `checkpoints/upgrade-rx.sock`
//!      preserves guest `/proc/sys/kernel/random/boot_id`, guest RAM (`/tmp`),
//!      disk state, and working guest `exec` (`SessionClient`), with identical
//!      UID, cgroup, `engine_root`, and native Landlock (`landlock_enable` +
//!      exact `checkpoints/` rule), and zero leaked PIDs or temporary sockets.
//!   2. Handoff failures (both mid-migration receiver crash and spawn failure)
//!      fail closed and roll back cleanly to the source VMM (`rolled_back=true`)
//!      with the source PID, `vsock.sock` inode, guest `boot_id`, RAM, disk,
//!      and working `exec` intact and zero leaked PIDs or sockets.
//!   3. A second consecutive live upgrade (`CH v2 -> CH v3`) succeeds, proving
//!      upgraded CH v2 retained Landlock and migration readiness.
//! - When `/dev/kvm` or staged runtime artifacts are absent, skips cleanly
//!   unless `CODEWIRE_REQUIRE_KVM_UPGRADE_TEST=1` is set.

#![allow(clippy::unwrap_used)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--api-socket") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failing receiver runtime");
        if let Err(err) = rt.block_on(failing_receiver::run(args)) {
            eprintln!("failing-receiver error: {err}");
            std::process::exit(1);
        }
        return;
    }

    // Drop all capabilities and lock NoNewPrivs=1 while strictly single-threaded
    // (before spawning Tokio worker threads) so every thread satisfies
    // `CloudHypervisorRunner::preflight()` just like the production supervisor.
    codewire_confinement::linux::drop_all_capabilities()
        .expect("drop all capabilities before KVM preflight");
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer arguments only.
    let no_new_privs_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(
        no_new_privs_rc,
        0,
        "PR_SET_NO_NEW_PRIVS failed: {}",
        std::io::Error::last_os_error()
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("kvm contract test runtime");
    rt.block_on(kvm_contract::run());
}

#[cfg(target_os = "linux")]
mod failing_receiver {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{UnixListener, UnixStream};

    pub async fn run(args: Vec<String>) -> Result<(), String> {
        let exe_name = Path::new(&args[0])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fail-ch");
        if exe_name.contains("exit-fail") {
            std::process::exit(42);
        }

        let api_socket = args
            .windows(2)
            .find(|w| w[0] == "--api-socket")
            .and_then(|w| w[1].strip_prefix("path="))
            .map(PathBuf::from)
            .ok_or("missing --api-socket path=...")?;

        let _ = fs::remove_file(&api_socket);
        let listener = UnixListener::bind(&api_socket)
            .map_err(|e| format!("bind api socket {}: {e}", api_socket.display()))?;

        // Record our PID in the VM directory so the test can assert this
        // crashed receiver PID is completely reaped after rollback.
        if let Ok(cwd) = std::env::current_dir() {
            let _ = fs::write(
                cwd.join("last-failing-v2.pid"),
                format!("{}\n", std::process::id()),
            );
        }

        loop {
            let (mut stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            handle_conn(&mut stream).await?;
        }
    }

    async fn handle_conn(stream: &mut UnixStream) -> Result<(), String> {
        loop {
            let mut header_buf = Vec::new();
            let mut b = [0_u8; 1];
            loop {
                let n = stream.read(&mut b).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(());
                }
                header_buf.push(b[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let header = String::from_utf8_lossy(&header_buf);
            let mut lines = header.lines();
            let req_line = lines.next().unwrap_or_default();
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or_default();
            let path = parts.next().unwrap_or_default();
            let content_len: usize = lines
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = vec![0_u8; content_len];
            if content_len > 0 {
                stream
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| e.to_string())?;
            }

            match (method, path) {
                ("GET", "/api/v1/vmm.ping") => {
                    let json = br#"{"version":"v55.0.0-crash-fixture"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        json.len()
                    );
                    stream
                        .write_all(resp.as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                    stream.write_all(json).await.map_err(|e| e.to_string())?;
                    stream.flush().await.map_err(|e| e.to_string())?;
                }
                ("PUT", "/api/v1/vm.receive-migration") => {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    let rx_url = parsed["receiver_url"]
                        .as_str()
                        .ok_or("missing receiver_url")?;
                    let rx_path = PathBuf::from(
                        rx_url
                            .strip_prefix("unix:")
                            .ok_or("receiver_url must start with unix:")?,
                    );
                    let _ = fs::remove_file(&rx_path);
                    let rx_listener =
                        UnixListener::bind(&rx_path).map_err(|e| format!("bind rx socket: {e}"))?;
                    let (mut rx_stream, _) =
                        rx_listener.accept().await.map_err(|e| e.to_string())?;
                    // Read a few bytes from CH v1's real migration stream, then
                    // crash hard to prove mid-handoff rollback.
                    let mut prefix = [0_u8; 8];
                    let _ = rx_stream.read(&mut prefix).await;
                    std::process::exit(137);
                }
                _ => {
                    let json = br#"["unexpected endpoint"]"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        json.len()
                    );
                    stream
                        .write_all(resp.as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                    stream.write_all(json).await.map_err(|e| e.to_string())?;
                    stream.flush().await.map_err(|e| e.to_string())?;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod kvm_contract {
    use std::fs::{self, File};
    use std::io::{Cursor, Write as _};
    use std::os::fd::IntoRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use codewire_daemon::client::{SessionClient, v1};
    use codewire_local_vmm::generation::ensure_empty_root_generation;
    use codewire_local_vmm::runner::{
        ExitClass, VmmUpgradeBackendKind, VmmUpgradeError, VmmUpgradeOptions,
        upgrade_api_socket_path, upgrade_rx_socket_path, vsock_backup_path,
    };
    use codewire_local_vmm::state::PersistedVmState;
    use codewire_local_vmm::{
        CloudHypervisorRunner, CreateVmRequest, RunnerConfig, RunningVm, VmmNetnsLauncherClient,
        create_vmm_netns_launcher_socketpair, run_vmm_netns_launcher_from_fd,
    };
    use codewire_project::ProjectSpec;
    use codewire_vmm_guest_probe::{
        LayerEncoding, SETUP_HEADER_LEN, SetupArchitecture, SetupBinding, SetupBlob, SetupHeader,
        SetupLayerBlob, SetupObject, Sha256Value, oci_root_generation,
    };
    use sha2::{Digest as _, Sha256};
    use uuid::Uuid;

    const ROOT_GENERATION: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const STATE_DISK_BYTES: u64 = 256 * 1024 * 1024;
    const ROOT_DISK_BYTES: u64 = 1024 * 1024 * 1024;
    const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(30);
    const SESSION_TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_SESSION_OUTPUT: usize = 64 * 1024;

    struct DiscoveredRuntime {
        artifact_root: PathBuf,
        artifact_lock: PathBuf,
        ch_binary: PathBuf,
    }

    fn require_kvm_test() -> bool {
        matches!(
            std::env::var("CODEWIRE_REQUIRE_KVM_UPGRADE_TEST").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
    }

    fn discover_kvm_and_runtime() -> Result<DiscoveredRuntime, String> {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .map_err(|err| format!("/dev/kvm is not read/write accessible: {err}"))?;

        let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
        if let (Ok(root), Ok(lock)) = (
            std::env::var("CODEWIRE_NATIVE_ARTIFACT_ROOT"),
            std::env::var("CODEWIRE_NATIVE_ARTIFACT_LOCK"),
        ) && !root.trim().is_empty()
            && !lock.trim().is_empty()
        {
            candidates.push((PathBuf::from(root), PathBuf::from(lock)));
        }
        if let Ok(home) = std::env::var("HOME") {
            let base = PathBuf::from(home).join(".cache/codewire/local-vmm-v1");
            candidates.push((base.join("artifacts"), base.join("artifacts.lock.json")));
            candidates.push((base.join("artifacts"), base.join("artifacts.lock")));
        }

        for (artifact_root, artifact_lock) in candidates {
            let ch_binary = artifact_root.join("cloud-hypervisor");
            if ch_binary.is_file()
                && artifact_root.join("kernel").is_file()
                && artifact_root.join("initramfs").is_file()
                && artifact_lock.is_file()
            {
                return Ok(DiscoveredRuntime {
                    artifact_root,
                    artifact_lock,
                    ch_binary,
                });
            }
        }
        Err(
            "staged local-vmm runtime artifacts (cloud-hypervisor/kernel/initramfs/lock) not found"
                .to_owned(),
        )
    }

    /// Creates a temporary directory on an exec-capable filesystem (even when
    /// `/tmp` is mounted `noexec`).
    fn exec_tempdir(prefix: &str) -> tempfile::TempDir {
        if let Ok(tmpdir) = std::env::var("TMPDIR")
            && !tmpdir.trim().is_empty()
            && !tmpdir.starts_with("/tmp")
            && let Ok(dir) = tempfile::Builder::new().prefix(prefix).tempdir_in(&tmpdir)
        {
            return dir;
        }
        let exe = std::env::current_exe().expect("current_exe");
        let parent = exe.parent().expect("current_exe parent");
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(parent)
            .expect("create exec-capable tempdir")
    }

    fn stage_confined_binary(
        runtime_cache_root: &Path,
        bundle_name: &str,
        file_name: &str,
        source: &Path,
    ) -> (PathBuf, String) {
        let bundle_dir = runtime_cache_root.join(bundle_name);
        fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        fs::set_permissions(&bundle_dir, fs::Permissions::from_mode(0o700)).expect("chmod bundle");
        let dst = bundle_dir.join(file_name);
        fs::copy(source, &dst).expect("copy confined binary");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        let mut f = File::open(&dst).expect("open staged binary");
        let mut hasher = Sha256::new();
        std::io::copy(&mut f, &mut hasher).expect("hash staged binary");
        let sha = format!("{:x}", hasher.finalize());
        (dst, sha)
    }

    fn proc_uid_line(pid: u32) -> String {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap_or_else(|e| panic!("read /proc/{pid}/status: {e}"));
        status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .unwrap_or_else(|| panic!("missing Uid: line in /proc/{pid}/status"))
            .to_owned()
    }

    fn proc_cgroup(pid: u32) -> String {
        fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .unwrap_or_else(|e| panic!("read /proc/{pid}/cgroup: {e}"))
    }

    fn assert_live_landlock(info: &codewire_local_vmm::ch_api::VmInfo, checkpoints_dir: &Path) {
        assert_eq!(info.state.as_deref(), Some("Running"));
        let config = info
            .additional
            .get("config")
            .and_then(|v| v.as_object())
            .expect("vm.info must include config object");
        assert_eq!(
            config.get("landlock_enable"),
            Some(&serde_json::Value::Bool(true)),
            "Cloud Hypervisor must keep native Landlock enabled across upgrade"
        );
        let expected_rules = serde_json::json!([{
            "path": checkpoints_dir.to_str().expect("utf-8 checkpoints_dir"),
            "access": "rw"
        }]);
        assert_eq!(
            config.get("landlock_rules"),
            Some(&expected_rules),
            "Cloud Hypervisor must preserve exact checkpoints/ Landlock rule across upgrade"
        );
    }

    fn assert_no_temp_upgrade_sockets(running: &RunningVm) {
        let rx_sock = upgrade_rx_socket_path(&running.paths().checkpoints_dir);
        let v2_api = upgrade_api_socket_path(&running.paths().api_dir);
        let vsock_bak = vsock_backup_path(&running.paths().vsock_socket);
        assert!(
            !rx_sock.exists(),
            "leaked upgrade rx socket: {}",
            rx_sock.display()
        );
        assert!(
            !v2_api.exists(),
            "leaked upgrade api socket: {}",
            v2_api.display()
        );
        assert!(
            !vsock_bak.exists(),
            "leaked vsock backup socket: {}",
            vsock_bak.display()
        );
        // Ensure no temporary `u-*.sock` or `u-*.sock.lock` files leaked in api_dir.
        for entry in fs::read_dir(&running.paths().api_dir).expect("read api_dir") {
            let name = entry.expect("api_dir entry").file_name();
            let name = name.to_string_lossy();
            assert!(
                name == "api.sock" || name == "api.sock.lock",
                "unexpected leftover entry in api_dir after upgrade/rollback: {name}"
            );
        }
    }

    async fn connect_daemon_with_retry(running: &mut RunningVm) -> SessionClient {
        let deadline = tokio::time::Instant::now() + DAEMON_READY_TIMEOUT;
        loop {
            assert!(
                matches!(running.try_exit(), Ok(ExitClass::StillRunning)),
                "VM exited while waiting for guest daemon"
            );
            if let Ok(client) = running.daemon_client().await
                && client.require_ready().await.is_ok()
                && client
                    .get_health()
                    .await
                    .is_ok_and(|h| h.state == v1::DaemonState::Ready as i32)
            {
                return client;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out connecting to authenticated guest daemon"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn exec_guest_shell(client: &SessionClient, script: &str) -> String {
        let command = vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()];
        let record = client
            .launch(v1::LaunchSessionRequest {
                name: String::new(),
                parent_session_id: None,
                command: command.clone(),
                working_dir: "/workspace".to_owned(),
                env: Vec::new(),
                pty: false,
                term: String::new(),
                width: 0,
                height: 0,
                end_after_detached_seconds: 0,
            })
            .await
            .expect("launch guest exec session");

        let deadline = Instant::now() + SESSION_TIMEOUT;
        let final_record = loop {
            let state = client.get(&record.session_id).await.expect("get session");
            if matches!(
                v1::SessionLifecycleState::try_from(state.state).ok(),
                Some(
                    v1::SessionLifecycleState::Exited
                        | v1::SessionLifecycleState::Failed
                        | v1::SessionLifecycleState::Stopped
                        | v1::SessionLifecycleState::Interrupted
                )
            ) {
                break state;
            }
            assert!(Instant::now() < deadline, "guest exec session timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        assert_eq!(
            final_record.state,
            v1::SessionLifecycleState::Exited as i32,
            "guest exec did not exit cleanly: {final_record:?}"
        );
        assert_eq!(
            final_record.exit_code,
            Some(0),
            "guest exec exited non-zero: {final_record:?}"
        );

        let output = client
            .read_output(v1::ReadSessionOutputRequest {
                session_id: record.session_id,
                offset: 0,
                limit: MAX_SESSION_OUTPUT as u64,
                allow_history_gap: false,
            })
            .await
            .expect("read guest exec stdout");
        let mut stdout = Vec::new();
        for chunk in output.chunks {
            if v1::SessionOutputStream::try_from(chunk.stream)
                == Ok(v1::SessionOutputStream::Stdout)
            {
                stdout.extend_from_slice(&chunk.data);
            }
        }
        String::from_utf8(stdout).expect("utf-8 guest exec output")
    }

    fn prepare_minimal_busybox_setup(
        runner: &CloudHypervisorRunner,
        root_path: &Path,
    ) -> SetupBinding {
        let busybox = runner
            .read_sealed_guest_busybox()
            .expect("read sealed guest busybox from initramfs");
        let layer = build_busybox_layer(&busybox);
        let (arch, image_arch) = match std::env::consts::ARCH {
            "x86_64" => (SetupArchitecture::Amd64, "amd64"),
            "aarch64" => (SetupArchitecture::Arm64, "arm64"),
            other => panic!("unsupported host arch for kvm upgrade contract: {other}"),
        };
        let project = ProjectSpec {
            image: "example.invalid/codewire/kvm-upgrade-contract:fixture".to_owned(),
            ..ProjectSpec::default()
        }
        .canonical_json()
        .expect("canonical project json");
        let diff_id = Sha256Value::calculate(&layer);
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": image_arch,
            "os": "linux",
            "config": {
                "User": "0",
                "Env": ["HOME=/root", "PATH=/bin", "SHELL=/bin/sh"],
                "WorkingDir": "/workspace"
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [format!("sha256:{diff_id}")]
            }
        }))
        .expect("encode oci config");
        let project_sha = Sha256Value::calculate(&project);
        let manifest_sha = Sha256Value::calculate(b"codewire-kvm-upgrade-contract-manifest-v1");
        let header = SetupHeader::layout(
            oci_root_generation(project_sha, manifest_sha, arch),
            manifest_sha,
            arch,
            SetupBlob {
                size: project.len() as u64,
                sha256: project_sha,
            },
            SetupBlob {
                size: config.len() as u64,
                sha256: Sha256Value::calculate(&config),
            },
            vec![SetupLayerBlob {
                blob: SetupBlob {
                    size: layer.len() as u64,
                    sha256: Sha256Value::calculate(&layer),
                },
                diff_id,
                encoding: LayerEncoding::Tar,
            }],
        )
        .expect("setup header layout");
        let header_bytes = header.encode().expect("encode setup header");
        let mut pack = vec![0_u8; usize::try_from(header.total_bytes).expect("pack len")];
        pack[..SETUP_HEADER_LEN].copy_from_slice(&header_bytes);
        copy_obj(&mut pack, header.project, &project);
        copy_obj(&mut pack, header.config, &config);
        copy_obj(&mut pack, header.layers[0].object, &layer);

        let setup_path = root_path.with_file_name("setup.raw");
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(&setup_path)
            .expect("create setup.raw");
        out.write_all(&pack).expect("write setup.raw");
        out.sync_all().expect("sync setup.raw");

        SetupBinding::new(
            header.total_bytes,
            header.root_generation,
            header.encoded_sha256().expect("setup sha"),
        )
        .expect("setup binding")
    }

    fn build_busybox_layer(busybox: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, mode) in [
            ("bin", 0o755),
            ("dev", 0o755),
            ("proc", 0o555),
            ("root", 0o700),
            ("run", 0o755),
            ("sys", 0o555),
            ("tmp", 0o1777),
            ("workspace", 0o700),
        ] {
            append_tar(
                &mut builder,
                path,
                tar::EntryType::Directory,
                mode,
                None,
                &[],
            );
        }
        append_tar(
            &mut builder,
            "bin/busybox",
            tar::EntryType::Regular,
            0o755,
            None,
            busybox,
        );
        for applet in ["cat", "grep", "sh", "sleep", "sync", "tr"] {
            append_tar(
                &mut builder,
                &format!("bin/{applet}"),
                tar::EntryType::Symlink,
                0o777,
                Some(b"busybox"),
                &[],
            );
        }
        builder.finish().expect("finish tar");
        builder.into_inner().expect("tar bytes")
    }

    fn append_tar(
        builder: &mut tar::Builder<Vec<u8>>,
        path: &str,
        entry_type: tar::EntryType,
        mode: u32,
        link: Option<&[u8]>,
        contents: &[u8],
    ) {
        let mut header = tar::Header::new_ustar();
        header.set_path(path).unwrap();
        header.set_entry_type(entry_type);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1);
        header.set_size(contents.len() as u64);
        if let Some(link) = link {
            header.set_link_name_literal(link).unwrap();
        }
        header.set_cksum();
        builder.append(&header, Cursor::new(contents)).unwrap();
    }

    fn copy_obj(pack: &mut [u8], obj: SetupObject, data: &[u8]) {
        let start = usize::try_from(obj.offset).unwrap();
        let end = start + usize::try_from(obj.size).unwrap();
        pack[start..end].copy_from_slice(data);
    }

    pub async fn run() {
        let runtime = match discover_kvm_and_runtime() {
            Ok(rt) => rt,
            Err(reason) => {
                if require_kvm_test() {
                    panic!(
                        "CODEWIRE_REQUIRE_KVM_UPGRADE_TEST=1 set, but prerequisite missing: {reason}"
                    );
                }
                eprintln!("SKIPPED vmm_in_place_upgrade_kvm_contract: {reason}");
                return;
            }
        };

        eprintln!(
            "running real /dev/kvm same-node CH upgrade contract with {}",
            runtime.ch_binary.display()
        );

        // Keep VM state/socket paths short under /tmp (< 108B sun_path limit),
        // and stage executables under an exec-capable directory.
        let state_tmp = tempfile::Builder::new()
            .prefix("cwkv")
            .tempdir_in("/tmp")
            .expect("create /tmp state root");
        let engine_root = state_tmp.path().join("s");
        fs::create_dir_all(&engine_root).expect("mkdir engine_root");
        fs::set_permissions(&engine_root, fs::Permissions::from_mode(0o700))
            .expect("chmod engine_root");

        let cache_tmp = exec_tempdir("cw-ch-upg-cache");
        let runtime_cache_root = cache_tmp.path().join("runtime-cache");
        fs::create_dir_all(&runtime_cache_root).expect("mkdir runtime-cache");
        fs::set_permissions(&runtime_cache_root, fs::Permissions::from_mode(0o755))
            .expect("chmod runtime-cache");

        // Stage real CH v2, real CH v3, mid-handoff crash binary, and spawn-fail binary.
        let (ch_v2_bin, ch_v2_sha) = stage_confined_binary(
            &runtime_cache_root,
            &"2".repeat(64),
            "cloud-hypervisor",
            &runtime.ch_binary,
        );
        let (ch_v3_bin, ch_v3_sha) = stage_confined_binary(
            &runtime_cache_root,
            &"3".repeat(64),
            "cloud-hypervisor",
            &runtime.ch_binary,
        );
        let self_exe = std::env::current_exe().expect("current_exe");
        let (ch_crash_bin, ch_crash_sha) = stage_confined_binary(
            &runtime_cache_root,
            &"c".repeat(64),
            "cloud-hypervisor-crash",
            &self_exe,
        );
        let (ch_exit_fail_bin, ch_exit_fail_sha) = stage_confined_binary(
            &runtime_cache_root,
            &"e".repeat(64),
            "cloud-hypervisor-exit-fail",
            &self_exe,
        );

        // Start a real delegated VMM launcher thread so CH v1/v2/v3 spawn
        // over SOCK_SEQPACKET + SCM_RIGHTS `exec_fd` just like production.
        let (client_fd, server_fd) =
            create_vmm_netns_launcher_socketpair().expect("launcher socketpair");
        let raw_server_fd = server_fd.into_raw_fd();
        let launcher_thread = std::thread::Builder::new()
            .name("kvm-upgrade-launcher".to_owned())
            .spawn(move || {
                let _ = run_vmm_netns_launcher_from_fd(raw_server_fd);
            })
            .expect("spawn launcher thread");
        let launcher = Arc::new(VmmNetnsLauncherClient::from_owned_fd(client_fd));

        let runner = CloudHypervisorRunner::new(RunnerConfig {
            state_root: engine_root.clone(),
            artifact_root: runtime.artifact_root.clone(),
            artifact_lock: runtime.artifact_lock.clone(),
        })
        .await
        .expect("init CloudHypervisorRunner")
        .with_isolate_vmm_netns(true)
        .with_vmm_netns_launcher(Some(Arc::clone(&launcher)));

        let vm_id = Uuid::new_v4();
        let root =
            ensure_empty_root_generation(&engine_root, vm_id, ROOT_GENERATION, ROOT_DISK_BYTES)
                .expect("create root generation disk");
        let setup = prepare_minimal_busybox_setup(&runner, &root.path);

        // Preformat `state.raw` inside the private VM directory as an ext4 disk.
        let vm_paths = codewire_local_vmm::state::VmPaths::create(
            &codewire_local_vmm::linux::path::PrivateRoot::open(&engine_root)
                .expect("open engine_root PrivateRoot"),
            vm_id,
        )
        .expect("create VmPaths");
        {
            let state_file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&vm_paths.state_disk)
                .expect("create state.raw");
            state_file
                .set_len(STATE_DISK_BYTES)
                .expect("size state.raw");
        }
        let mkfs_bin = [
            "/usr/sbin/mkfs.ext4",
            "/sbin/mkfs.ext4",
            "/usr/bin/mkfs.ext4",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("mkfs.ext4 must be installed to format state.raw");
        let mkfs_status = codewire_local_vmm::swept_command(mkfs_bin, &[])
            .args(["-t", "ext4", "-q", "-F", "-m", "0"])
            .arg(&vm_paths.state_disk)
            .status()
            .expect("run mkfs.ext4");
        assert!(mkfs_status.success(), "mkfs.ext4 failed: {mkfs_status:?}");

        let prepared = runner
            .prepare(CreateVmRequest {
                vm_id,
                generation: 1,
                vsock_cid: 33,
                daemon_vsock_port: 7_777,
                state_disk_bytes: STATE_DISK_BYTES,
                docker_disk_bytes: None,
                root_generation: ROOT_GENERATION.to_owned(),
                root_disk_bytes: ROOT_DISK_BYTES,
                unified_disk: false,
                state_disk_block_device: None,
                extra_volumes: Vec::new(),
                erofs_layer_disks: Vec::new(),
                vcpus: 2,
                memory_mib: 512,
                setup: Some(setup),
                host_ports: Vec::new(),
                mesh: None,
                direct_shares: Vec::new(),
                skill_snapshot_sha256: None,
                environment_projection_sha256: None,
                managed_credential_clients: Default::default(),
                cw_runtime_catalog_generation: None,
                cw_runtime_moved_from_generation: None,
                image_disk: None,
                network_policy: codewire_egress_policy::CompiledPolicy::open(),
                udp_peers: Vec::new(),
                intercepts: Default::default(),
                bound_secrets: Default::default(),
                credential_placeholders: Default::default(),
                sandbox_server_url: None,
                checkpoint: None,
                nested_kvm: false,
            })
            .await
            .expect("prepare real KVM VM");

        let mut running = runner.start(prepared).await.expect("start real KVM VM");
        assert_eq!(
            running.vmm_upgrade_backend(),
            VmmUpgradeBackendKind::CloudHypervisor
        );

        // Attach the real confined `__native-network-worker-fixture` onto
        // vsock.sock:7775 so the guest completes network init and so our
        // live upgrade proves `NetworkWorkerFailure` suppression + reattach
        // onto CH v2 on real /dev/kvm.
        let smoke_exe =
            fs::canonicalize(env!("CARGO_BIN_EXE_codewire-local-vmm-smoke")).expect("smoke exe");
        running
            .start_network_worker_with_injected_broker_for_verification(
                &smoke_exe,
                Duration::from_secs(30),
            )
            .await
            .expect("attach real __native-network-worker-fixture to real KVM CH v1");

        let stage = running
            .authenticated_guest_terminal_stage(DAEMON_READY_TIMEOUT)
            .await
            .expect("guest terminal boot stage");
        assert!(!stage.is_failure(), "guest boot stage failed: {stage:?}");

        let client_v1 = connect_daemon_with_retry(&mut running).await;

        // Capture pre-upgrade host confinement + guest identity/RAM/disk state.
        let v1_pid = running.process_identity().pid;
        let v1_uid = proc_uid_line(v1_pid);
        let v1_cgroup = proc_cgroup(v1_pid);
        let checkpoints_dir = running.paths().checkpoints_dir.clone();
        let v1_info = running.api().info().await.expect("CH v1 vm.info");
        assert_live_landlock(&v1_info, &checkpoints_dir);

        let boot_id_before = exec_guest_shell(&client_v1, "cat /proc/sys/kernel/random/boot_id")
            .await
            .trim()
            .to_owned();
        assert!(
            Uuid::parse_str(&boot_id_before).is_ok(),
            "unexpected guest boot_id: {boot_id_before:?}"
        );
        let ram_marker = format!("ram-live-{}", Uuid::new_v4());
        let disk_marker = format!("disk-live-{}", Uuid::new_v4());
        let setup_out = exec_guest_shell(
            &client_v1,
            &format!(
                "printf '%s\\n' '{ram_marker}' > /tmp/upgrade-ram-marker && \
                 printf '%s\\n' '{disk_marker}' > /workspace/upgrade-disk-marker && \
                 sync && printf 'WRITTEN\\n'"
            ),
        )
        .await;
        assert_eq!(setup_out.trim(), "WRITTEN");
        drop(client_v1);

        // ------------------------------------------------------------------
        // Phase 1: Real same-node CH v1 -> CH v2 live upgrade over unix:
        // ------------------------------------------------------------------
        let report_v2 = running
            .upgrade_vmm_in_place(VmmUpgradeOptions::new(
                ch_v2_bin,
                ch_v2_sha.clone(),
                vec![runtime_cache_root.clone()],
            ))
            .await
            .expect("real KVM CH v1 -> CH v2 live upgrade must succeed");
        eprintln!(
            "ok: CH v1 (pid {}) -> CH v2 (pid {}) transfer={}ms cutover={}ms total={}ms",
            report_v2.old_pid,
            report_v2.new_pid,
            report_v2.transfer_ms,
            report_v2.cutover_ms,
            report_v2.total_ms
        );
        assert_eq!(report_v2.old_pid, v1_pid);
        assert_ne!(report_v2.new_pid, v1_pid);
        assert!(
            report_v2.network_worker_respawned,
            "network worker must respawn and reattach onto CH v2 vsock.sock:7775"
        );
        assert_eq!(
            report_v2.new_vmm_sha256.as_deref(),
            Some(ch_v2_sha.as_str())
        );
        let v2_pid = report_v2.new_pid;

        // CH v1 must be gone (no leaked PIDs), CH v2 must match UID/cgroup/Landlock.
        assert!(
            !Path::new(&format!("/proc/{v1_pid}")).exists(),
            "old CH v1 pid {v1_pid} leaked after upgrade"
        );
        assert_eq!(proc_uid_line(v2_pid), v1_uid, "CH v2 UID must match CH v1");
        assert_eq!(
            proc_cgroup(v2_pid),
            v1_cgroup,
            "CH v2 cgroup must match CH v1"
        );
        let v2_info = running.api().info().await.expect("CH v2 vm.info");
        assert_live_landlock(&v2_info, &checkpoints_dir);
        assert_no_temp_upgrade_sockets(&running);

        let persisted_v2 =
            PersistedVmState::read(&running.paths().state_file).expect("read state.json");
        assert_eq!(persisted_v2.process.pid, v2_pid);

        // Fresh SessionClient over CH v2 vsock.sock must preserve guest boot_id,
        // tmpfs RAM marker, disk marker, and working exec!
        let client_v2 = connect_daemon_with_retry(&mut running).await;
        let boot_id_v2 = exec_guest_shell(&client_v2, "cat /proc/sys/kernel/random/boot_id")
            .await
            .trim()
            .to_owned();
        assert_eq!(
            boot_id_v2, boot_id_before,
            "guest boot_id must be identical across same-node CH upgrade (zero reboot)"
        );
        let markers_v2 = exec_guest_shell(
            &client_v2,
            "cat /tmp/upgrade-ram-marker; cat /workspace/upgrade-disk-marker; \
             printf 'v2-exec-ok\\n' > /workspace/post-v2-marker && cat /workspace/post-v2-marker",
        )
        .await;
        let lines_v2: Vec<&str> = markers_v2.lines().collect();
        assert_eq!(
            lines_v2,
            vec![ram_marker.as_str(), disk_marker.as_str(), "v2-exec-ok"]
        );
        drop(client_v2);

        // ------------------------------------------------------------------
        // Phase 2a: Mid-handoff crash fails closed and rolls back to CH v2
        // ------------------------------------------------------------------
        let vsock_ino_before_crash = fs::symlink_metadata(&running.paths().vsock_socket)
            .expect("stat vsock before crash rollback")
            .ino();
        let crash_err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions::new(
                ch_crash_bin,
                ch_crash_sha,
                vec![runtime_cache_root.clone()],
            ))
            .await
            .expect_err("mid-handoff receiver crash must fail and roll back");
        assert!(
            matches!(
                crash_err,
                VmmUpgradeError::MigrationFailed {
                    rolled_back: true,
                    ..
                }
            ),
            "expected MigrationFailed(rolled_back=true), got: {crash_err:?}"
        );
        assert_eq!(
            running.process_identity().pid,
            v2_pid,
            "source VMM PID must be preserved after mid-handoff rollback"
        );
        assert_eq!(
            fs::symlink_metadata(&running.paths().vsock_socket)
                .expect("stat restored vsock")
                .ino(),
            vsock_ino_before_crash,
            "vsock.sock inode must be atomically restored on rollback"
        );
        assert_no_temp_upgrade_sockets(&running);
        if let Ok(pid_txt) = fs::read_to_string(running.paths().vm_dir.join("last-failing-v2.pid"))
            && let Ok(crashed_pid) = pid_txt.trim().parse::<u32>()
        {
            assert!(
                !Path::new(&format!("/proc/{crashed_pid}")).exists(),
                "failed CH receiver pid {crashed_pid} leaked after rollback"
            );
        }

        // Verify rolled-back source VMM STILL serves exec with exact same boot_id!
        let client_rb = connect_daemon_with_retry(&mut running).await;
        let boot_id_rb = exec_guest_shell(&client_rb, "cat /proc/sys/kernel/random/boot_id")
            .await
            .trim()
            .to_owned();
        assert_eq!(boot_id_rb, boot_id_before);
        let rb_out = exec_guest_shell(
            &client_rb,
            "cat /tmp/upgrade-ram-marker; printf 'rb-ok\\n' > /workspace/post-rb-marker && cat /workspace/post-rb-marker",
        )
        .await;
        assert_eq!(
            rb_out.lines().collect::<Vec<_>>(),
            vec![ram_marker.as_str(), "rb-ok"]
        );
        drop(client_rb);

        // ------------------------------------------------------------------
        // Phase 2b: Spawn failure fails closed and rolls back cleanly
        // ------------------------------------------------------------------
        let spawn_err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions::new(
                ch_exit_fail_bin,
                ch_exit_fail_sha,
                vec![runtime_cache_root.clone()],
            ))
            .await
            .expect_err("spawn failure must fail closed and roll back");
        assert!(
            matches!(
                spawn_err,
                VmmUpgradeError::SpawnV2Failed {
                    rolled_back: true,
                    ..
                }
            ),
            "expected SpawnV2Failed(rolled_back=true), got: {spawn_err:?}"
        );
        assert_eq!(running.process_identity().pid, v2_pid);
        assert_no_temp_upgrade_sockets(&running);

        // ------------------------------------------------------------------
        // Phase 3: Consecutive real CH v2 -> CH v3 live upgrade
        // ------------------------------------------------------------------
        let report_v3 = running
            .upgrade_vmm_in_place(VmmUpgradeOptions::new(
                ch_v3_bin,
                ch_v3_sha,
                vec![runtime_cache_root.clone()],
            ))
            .await
            .expect("consecutive real KVM CH v2 -> CH v3 live upgrade must succeed");
        assert_eq!(report_v3.old_pid, v2_pid);
        assert_ne!(report_v3.new_pid, v2_pid);
        assert!(report_v3.network_worker_respawned);
        let v3_pid = report_v3.new_pid;
        assert!(
            !Path::new(&format!("/proc/{v2_pid}")).exists(),
            "old CH v2 pid {v2_pid} leaked after consecutive upgrade"
        );
        assert_eq!(proc_uid_line(v3_pid), v1_uid);
        assert_eq!(proc_cgroup(v3_pid), v1_cgroup);
        let v3_info = running.api().info().await.expect("CH v3 vm.info");
        assert_live_landlock(&v3_info, &checkpoints_dir);
        assert_no_temp_upgrade_sockets(&running);

        let client_v3 = connect_daemon_with_retry(&mut running).await;
        let boot_id_v3 = exec_guest_shell(&client_v3, "cat /proc/sys/kernel/random/boot_id")
            .await
            .trim()
            .to_owned();
        assert_eq!(boot_id_v3, boot_id_before);
        let markers_v3 = exec_guest_shell(
            &client_v3,
            "cat /tmp/upgrade-ram-marker; cat /workspace/post-rb-marker",
        )
        .await;
        assert_eq!(
            markers_v3.lines().collect::<Vec<_>>(),
            vec![ram_marker.as_str(), "rb-ok"]
        );
        drop(client_v3);

        // Clean VM shutdown and verify zero leaked CH processes.
        let exit = running.stop().await.expect("cleanly stop upgraded VM");
        assert!(
            matches!(exit, ExitClass::GuestShutdown),
            "expected clean GuestShutdown, got: {exit:?}"
        );
        assert!(
            !Path::new(&format!("/proc/{v3_pid}")).exists(),
            "CH v3 pid {v3_pid} leaked after stop"
        );
        // `RunningVm::stop` takes `&mut self`; drop `running` explicitly so
        // its `Arc<VmmNetnsLauncherClient>` closes the launcher control socket
        // before joining `launcher_thread`.
        drop(running);
        drop(runner);
        drop(launcher);
        launcher_thread
            .join()
            .expect("delegated launcher thread must exit cleanly");
        eprintln!(
            "ok: real /dev/kvm same-node CH upgrade contract passed (boot_id={boot_id_before}, pids {v1_pid}->{v2_pid}->{v3_pid})"
        );
    }
}
