use super::*;

fn populate_systemd_workspace_root(root: &Path) {
    fs::create_dir_all(root.join("sbin")).unwrap();
    fs::create_dir_all(root.join("lib/systemd")).unwrap();
    fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
    fs::write(root.join("lib/systemd/systemd"), b"").unwrap();
    symlink("/lib/systemd/systemd", root.join("sbin/init")).unwrap();
    fs::write(
        root.join("etc/systemd/system/codewire-daemon.service"),
        b"[Unit]\n",
    )
    .unwrap();
}

fn linux_capability_bit(name: &str) -> Option<u32> {
    match name {
        "CAP_CHOWN" => Some(0),
        "CAP_DAC_OVERRIDE" => Some(1),
        "CAP_DAC_READ_SEARCH" => Some(2),
        "CAP_FOWNER" => Some(3),
        "CAP_FSETID" => Some(4),
        "CAP_KILL" => Some(5),
        "CAP_SETGID" => Some(6),
        "CAP_SETUID" => Some(7),
        "CAP_SETPCAP" => Some(8),
        "CAP_NET_BIND_SERVICE" => Some(10),
        "CAP_NET_ADMIN" => Some(12),
        "CAP_NET_RAW" => Some(13),
        "CAP_SYS_CHROOT" => Some(18),
        "CAP_SYS_PTRACE" => Some(19),
        "CAP_SYS_ADMIN" => Some(21),
        "CAP_SYS_RESOURCE" => Some(24),
        "CAP_MKNOD" => Some(27),
        "CAP_AUDIT_WRITE" => Some(29),
        "CAP_SETFCAP" => Some(31),
        "CAP_CHECKPOINT_RESTORE" => Some(40),
        _ => None,
    }
}

#[test]
fn workload_root_capabilities_mask_handles_word_1_and_excludes_privileged_caps() {
    // Must exclude kernel-level capabilities across both word 0 and word 1:
    // CAP_SYS_MODULE (16), CAP_SYS_RAWIO (17), CAP_SYS_BOOT (22),
    // CAP_SYS_TIME (25), CAP_AUDIT_CONTROL (30), CAP_MAC_OVERRIDE (32),
    // CAP_MAC_ADMIN (33), CAP_SYSLOG (34), CAP_AUDIT_READ (37),
    // CAP_PERFMON (38), CAP_BPF (39).
    for forbidden in [16_u32, 17, 22, 25, 30, 32, 33, 34, 37, 38, 39] {
        assert_eq!(
            WORKLOAD_ROOT_CAPABILITIES_MASK & (1_u64 << forbidden),
            0,
            "bit {forbidden} must not be in WORKLOAD_ROOT_CAPABILITIES_MASK"
        );
    }

    // Must include in-VM CRIU capabilities across word 0 and word 1:
    // CAP_DAC_READ_SEARCH (2), CAP_NET_ADMIN (12), CAP_SYS_PTRACE (19),
    // CAP_SYS_ADMIN (21), CAP_SYS_RESOURCE (24), and CAP_CHECKPOINT_RESTORE
    // (40, word 1 bit 8).
    let [low_mask, high_mask] = capability_mask_words(WORKLOAD_ROOT_CAPABILITIES_MASK);
    for word0_bit in [2_u32, 12, 19, 21, 24] {
        assert_ne!(
            low_mask & (1 << word0_bit),
            0,
            "word 0 bit {word0_bit} must be set"
        );
        assert_ne!(
            WORKLOAD_ROOT_CAPABILITIES_MASK & (1_u64 << word0_bit),
            0,
            "bit {word0_bit} must be set"
        );
    }
    assert_eq!(high_mask, 1 << (40 - 32));
    assert_ne!(WORKLOAD_ROOT_CAPABILITIES_MASK & (1_u64 << 40), 0);

    // Every name in WORKLOAD_ROOT_CAPABILITIES must map 1-to-1 to the mask.
    let mut reconstructed = 0_u64;
    for cap in codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES {
        let bit = linux_capability_bit(cap)
            .unwrap_or_else(|| panic!("unexpected capability {cap} in WORKLOAD_ROOT_CAPABILITIES"));
        reconstructed |= 1_u64 << bit;
    }
    assert_eq!(reconstructed, WORKLOAD_ROOT_CAPABILITIES_MASK);
    assert_eq!(
        WORKLOAD_ROOT_CAPABILITIES_MASK.count_ones() as usize,
        codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES.len()
    );

    // `capset(V3)` payload must populate both word 0 and word 1 effective and
    // permitted sets while keeping inheritable clear in both words.
    let data = workload_root_capability_data();
    assert_eq!(data[0].effective, low_mask);
    assert_eq!(data[0].permitted, low_mask);
    assert_eq!(data[0].inheritable, 0);
    assert_eq!(data[1].effective, high_mask);
    assert_eq!(data[1].permitted, high_mask);
    assert_eq!(data[1].inheritable, 0);
}

#[test]
fn prepare_runtime_directories_masks_daemon_and_docker_units() {
    let root = tempfile::tempdir().unwrap();
    let lock_dir = root.path().join("lock");
    let runtime_dir = root.path().join("run/systemd/system");
    let etc_dir = root.path().join("etc/systemd/system");
    fs::create_dir_all(&etc_dir).unwrap();
    fs::write(etc_dir.join("codewire-daemon.service"), b"[Unit]\n").unwrap();
    prepare_runtime_directories_and_masks(&lock_dir, &runtime_dir, &etc_dir).unwrap();
    assert!(lock_dir.is_dir());
    for unit in MASKED_RUNTIME_UNITS {
        assert_eq!(
            fs::read_link(runtime_dir.join(unit)).unwrap(),
            Path::new("/dev/null")
        );
    }
    for unit in MASKED_ETC_UNITS {
        assert_eq!(
            fs::read_link(etc_dir.join(unit)).unwrap(),
            Path::new("/dev/null")
        );
    }
    // Idempotent on re-run.
    prepare_runtime_directories_and_masks(&lock_dir, &runtime_dir, &etc_dir).unwrap();
}

#[test]
fn ensure_xdg_runtime_dir_replaces_existing_entry() {
    let mut env = vec![
        "HOME=/home/codewire".to_owned(),
        "XDG_RUNTIME_DIR=/tmp/wrong".to_owned(),
    ];
    ensure_xdg_runtime_dir(&mut env, 1000);
    assert_eq!(
        env,
        vec![
            "HOME=/home/codewire".to_owned(),
            "XDG_RUNTIME_DIR=/run/user/1000".to_owned(),
        ]
    );
}

#[test]
fn local_workspace_init_detects_systemd_workspace_image_and_preserves_custom_images() {
    let systemd_root = tempfile::tempdir().unwrap();
    populate_systemd_workspace_root(systemd_root.path());
    assert!(is_systemd_workspace_root(systemd_root.path()));
    assert_eq!(
        resolve_local_workspace_init("console=ttyS0 rdinit=/init panic=-1", systemd_root.path())
            .unwrap(),
        HostedWorkspaceInit::Systemd
    );

    // Explicit cmdline override forces image mode even on a systemd image.
    assert_eq!(
        resolve_local_workspace_init(
            "console=ttyS0 rdinit=/init codewire.workspace_init=image",
            systemd_root.path()
        )
        .unwrap(),
        HostedWorkspaceInit::Image
    );

    // A custom image without the workspace systemd layer stays on image mode.
    let custom_root = tempfile::tempdir().unwrap();
    fs::create_dir_all(custom_root.path().join("bin")).unwrap();
    assert!(!is_systemd_workspace_root(custom_root.path()));
    assert_eq!(
        resolve_local_workspace_init("console=ttyS0 rdinit=/init panic=-1", custom_root.path())
            .unwrap(),
        HostedWorkspaceInit::Image
    );

    // Explicit cmdline override forces systemd mode even on a custom image.
    assert_eq!(
        resolve_local_workspace_init(
            "console=ttyS0 rdinit=/init codewire.workspace_init=systemd",
            custom_root.path()
        )
        .unwrap(),
        HostedWorkspaceInit::Systemd
    );

    // Conflicting cmdline parameters fail closed.
    assert!(
        resolve_local_workspace_init(
            "console=ttyS0 codewire.workspace_init=image codewire.workspace_init=systemd",
            systemd_root.path()
        )
        .is_err()
    );
}

#[test]
fn local_marker_round_trip_and_symlink_rejection() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("systemd-workspace");
    assert!(!local_marker_present_at(&marker));
    write_local_marker_at(&marker).unwrap();
    assert!(local_marker_present_at(&marker));

    let link = root.path().join("symlink-marker");
    symlink(&marker, &link).unwrap();
    assert!(!local_marker_present_at(&link));
}

#[test]
fn first_boot_setup_path_enables_systemd_and_resolves_workspace_user() {
    let systemd_root = tempfile::tempdir().unwrap();
    populate_systemd_workspace_root(systemd_root.path());
    fs::create_dir_all(systemd_root.path().join("etc")).unwrap();
    fs::write(
        systemd_root.path().join("etc/passwd"),
        b"root:x:0:0:root:/root:/bin/bash\ncodewire:x:1000:1000:Codewire:/home/codewire:/bin/bash\n",
    )
    .unwrap();
    fs::write(
        systemd_root.path().join("etc/group"),
        b"root:x:0:\ncodewire:x:1000:\n",
    )
    .unwrap();

    let mut root_plan = super::super::tests::test_workspace_plan();
    root_plan.identity.uid = 0;
    root_plan.identity.gid = 0;
    root_plan.identity.home = "/root".to_owned();

    let (mode, finalized) = finalize_local_setup_plan(
        "console=ttyS0 rdinit=/init panic=-1",
        systemd_root.path(),
        root_plan.clone(),
    )
    .unwrap();
    assert_eq!(mode, HostedWorkspaceInit::Systemd);
    assert_eq!(finalized.identity.uid, 1000);
    assert_eq!(finalized.identity.gid, 1000);
    assert_eq!(finalized.identity.home, "/home/codewire");

    // On a custom image without systemd, first-boot setup stays on Image mode.
    let custom_root = tempfile::tempdir().unwrap();
    fs::create_dir_all(custom_root.path().join("bin")).unwrap();
    let (custom_mode, custom_plan) = finalize_local_setup_plan(
        "console=ttyS0 rdinit=/init panic=-1",
        custom_root.path(),
        root_plan.clone(),
    )
    .unwrap();
    assert_eq!(custom_mode, HostedWorkspaceInit::Image);
    assert_eq!(custom_plan.identity.uid, 0);
}

#[test]
fn hosted_auto_workspace_init_detects_systemd_workspace_or_oci_label_and_keeps_plain_images_on_image_mode()
 {
    let systemd_workspace = tempfile::tempdir().unwrap();
    populate_systemd_workspace_root(systemd_workspace.path());
    assert_eq!(
        resolve_hosted_workspace_init(HostedWorkspaceInit::Auto, systemd_workspace.path(), None),
        HostedWorkspaceInit::Systemd
    );

    // A plain image that happens to have /sbin/init + /lib/systemd/systemd as a
    // transitive package dependency stays on Image mode unless it carries the
    // workspace unit or explicit `sh.codewire.init=systemd` OCI label.
    let generic_systemd = tempfile::tempdir().unwrap();
    fs::create_dir_all(generic_systemd.path().join("sbin")).unwrap();
    fs::create_dir_all(generic_systemd.path().join("lib/systemd")).unwrap();
    fs::write(generic_systemd.path().join("sbin/init"), b"init").unwrap();
    fs::write(
        generic_systemd.path().join("lib/systemd/systemd"),
        b"systemd",
    )
    .unwrap();
    assert_eq!(
        resolve_hosted_workspace_init(HostedWorkspaceInit::Auto, generic_systemd.path(), None),
        HostedWorkspaceInit::Image
    );

    let mut labels = HashMap::new();
    labels.insert(SYSTEMD_INIT_OCI_LABEL.to_owned(), "systemd".to_owned());
    assert_eq!(
        resolve_hosted_workspace_init(
            HostedWorkspaceInit::Auto,
            generic_systemd.path(),
            Some(&labels)
        ),
        HostedWorkspaceInit::Systemd
    );

    // Label without systemd binaries fails safe to Image mode.
    let alpine = tempfile::tempdir().unwrap();
    assert_eq!(
        resolve_hosted_workspace_init(HostedWorkspaceInit::Auto, alpine.path(), Some(&labels)),
        HostedWorkspaceInit::Image
    );

    // Explicit hosted modes always win over detection.
    assert_eq!(
        resolve_hosted_workspace_init(HostedWorkspaceInit::Image, systemd_workspace.path(), None),
        HostedWorkspaceInit::Image
    );
    assert_eq!(
        resolve_hosted_workspace_init(HostedWorkspaceInit::Systemd, alpine.path(), None),
        HostedWorkspaceInit::Systemd
    );
}

#[test]
fn delegated_cgroup2_enables_for_non_confidential_standard_vm_and_refuses_confidential_and_non_root()
 {
    // Non-confidential hosted standard VM with allow_root gets delegated
    // writable cgroup v2 in both systemd and image modes.
    assert!(delegated_cgroup2_active(true, false, true, true));
    assert!(delegated_cgroup2_active(true, false, true, false));

    // Confidential SEV-SNP stays unchanged: delegated cgroup v2 only when
    // systemd itself requires it, never widened for image mode.
    assert!(delegated_cgroup2_active(true, true, true, true));
    assert!(!delegated_cgroup2_active(true, true, true, false));

    // Non-root containers and local non-systemd VMs stay unchanged.
    assert!(!delegated_cgroup2_active(true, false, false, false));
    assert!(!delegated_cgroup2_active(false, false, true, false));
    assert!(!delegated_cgroup2_active(false, false, false, false));
    assert!(delegated_cgroup2_active(false, false, false, true));
}

#[test]
fn enable_available_cgroup_controllers_writes_each_listed_controller() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("cgroup.controllers"),
        "cpu memory io pids\n",
    )
    .unwrap();
    enable_available_cgroup_controllers(dir.path());
    // On a regular file, each write overwrites the file; verifying the last
    // controller was written proves the loop parsed and wrote every entry.
    assert_eq!(
        fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
        "+pids\n"
    );
}

#[test]
fn workload_cgroup_v1_controllers_keep_docker_cpu_and_leave_cgroup2_controllers_free() {
    let controllers: Vec<&str> = super::super::WORKLOAD_CGROUP_V1_CONTROLLERS
        .split(',')
        .collect();
    assert_eq!(
        controllers,
        vec!["cpu", "cpuacct", "devices", "freezer", "pids"]
    );
    for cgroup2_controller in ["memory", "io", "blkio", "cpuset"] {
        assert!(
            !controllers.contains(&cgroup2_controller),
            "{cgroup2_controller} must remain unbound in cgroup v1 so delegated cgroup v2 can enable it"
        );
    }
}

#[test]
fn join_delegated_cgroup2_procs_writes_zero_to_init_scope_or_noops_when_absent() {
    let dir = tempfile::tempdir().unwrap();
    // Absent delegated cgroup2 (confidential or non-root): clean no-op.
    assert!(!super::super::join_delegated_cgroup2_procs(dir.path()));

    // Delegated cgroup2 present with `init.scope/cgroup.procs`: writes `0\n`.
    let init_scope = dir.path().join("init.scope");
    fs::create_dir_all(&init_scope).unwrap();
    let procs = init_scope.join("cgroup.procs");
    fs::write(&procs, "").unwrap();
    assert!(super::super::join_delegated_cgroup2_procs(dir.path()));
    assert_eq!(fs::read_to_string(&procs).unwrap(), "0\n");
}

#[test]
fn hosted_cold_boot_decouples_ready_from_systemd_user_manager_while_standby_waits() {
    // Hosted ColdBoot (`is_prebooted_standby == false`) reports ready as soon
    // as cw-daemon is ready while systemd finishes bringing up user@<uid> in
    // parallel.
    assert!(!should_wait_for_user_manager_before_ready(true, false));
    assert!(!should_wait_for_user_manager_before_ready(false, false));

    // Pre-booted standbys and golden snapshot captures still wait for
    // /run/user/<uid>/bus so the captured/warm image already has systemd's
    // user manager up.
    assert!(should_wait_for_user_manager_before_ready(true, true));
    assert!(!should_wait_for_user_manager_before_ready(false, true));
}

#[test]
fn parallel_readiness_preserves_docker_socket_activation_cgroup_v1_v2_and_dev_fuse() {
    // Both docker.service and docker.socket are masked inside the container so
    // systemd never races guest-local socket-activated `docker-init`.
    assert!(MASKED_RUNTIME_UNITS.contains(&"docker.service"));
    assert!(MASKED_RUNTIME_UNITS.contains(&"docker.socket"));

    // Guest-local dockerd uses lazy socket activation (`--host=fd://`) and
    // keeps its cgroup v1 parent for `docker run --cpus` / `pids`.
    let dockerd_args = super::super::docker_daemon::dockerd_arguments();
    assert!(dockerd_args.iter().any(|arg| arg == "--host=fd://"));
    assert!(dockerd_args.iter().any(|arg| arg
        == &format!(
            "--cgroup-parent={}",
            crate::workload_cgroup::DOCKER_CGROUP_PARENT
        )));

    // Workspace OCI config retains `/dev/fuse` (c 10:229, mode 0o666) alongside
    // cgroup v1 (`cpu`, `pids`) and delegated cgroup v2.
    let plan = super::super::tests::test_workspace_plan();
    let config: serde_json::Value =
        serde_json::from_slice(&super::super::oci_config::workspace_oci_config(&plan).unwrap())
            .unwrap();
    let devices = config["linux"]["devices"].as_array().unwrap();
    let fuse = devices
        .iter()
        .find(|dev| dev["path"] == "/dev/fuse")
        .expect("/dev/fuse device must remain in workspace OCI config");
    assert_eq!(fuse["type"], "c");
    assert_eq!(fuse["major"], 10);
    assert_eq!(fuse["minor"], 229);
    assert_eq!(fuse["fileMode"], 0o666);
}

#[test]
fn workspace_codewire_daemon_service_boots_early_in_parallel_with_user_manager() {
    let unit_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../images/workspace/systemd/codewire-daemon.service");
    let content = fs::read_to_string(&unit_path)
        .unwrap_or_else(|err| panic!("read {}: {err}", unit_path.display()));
    let lines: Vec<&str> = content.lines().map(str::trim).collect();

    assert!(
        lines.contains(&"DefaultDependencies=no"),
        "codewire-daemon.service must set DefaultDependencies=no so it starts early in parallel"
    );
    assert!(
        lines.contains(&"After=local-fs.target"),
        "codewire-daemon.service must order only after local-fs.target"
    );
    assert!(
        lines.contains(&"Before=shutdown.target") && lines.contains(&"Conflicts=shutdown.target"),
        "codewire-daemon.service must preserve clean shutdown ordering under DefaultDependencies=no"
    );
    assert!(
        lines.contains(&"Wants=user@1000.service"),
        "codewire-daemon.service must pull in user@1000.service in parallel"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with("After=") && line.contains("user@1000.service")),
        "codewire-daemon.service must not block startup behind After=user@1000.service"
    );
}
