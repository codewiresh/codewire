use super::*;

#[test]
fn upgrade_socket_paths_place_rx_in_checkpoints_and_backup_beside_vsock() {
    let checkpoints = Path::new("/run/cw/vm-1/checkpoints");
    let api_dir = Path::new("/run/cw/vm-1/api");
    let vsock = Path::new("/run/cw/vm-1/vsock/vsock.sock");

    assert_eq!(
        upgrade_rx_socket_path(checkpoints),
        PathBuf::from("/run/cw/vm-1/checkpoints/upgrade-rx.sock")
    );
    assert_eq!(
        upgrade_api_socket_path(api_dir),
        PathBuf::from("/run/cw/vm-1/api/upgrade-api.sock")
    );
    assert_eq!(
        vsock_backup_path(vsock),
        PathBuf::from("/run/cw/vm-1/vsock/vsock.sock.v1-bak")
    );
    assert_eq!(
        api_socket_lock_path(&api_dir.join("api.sock")),
        PathBuf::from("/run/cw/vm-1/api/api.sock.lock")
    );
    let uniq_a = unique_upgrade_api_socket_path(api_dir);
    let uniq_b = unique_upgrade_api_socket_path(api_dir);
    assert_ne!(uniq_a, uniq_b);
    assert_eq!(uniq_a.parent(), Some(api_dir));
    assert!(
        uniq_a
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("u-")
                && n.ends_with(".sock")
                && n.len() <= UPGRADE_API_SOCKET_NAME.len()),
        "unexpected unique api socket path: {}",
        uniq_a.display()
    );
}

#[test]
fn receive_migration_command_spec_passes_landlock_and_validates() {
    let spec = CommandSpec::receive_migration(
        PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        Path::new("/run/cw/vm-1/api/upgrade-api.sock"),
    )
    .expect("receive_migration CommandSpec should validate");
    let args: Vec<String> = spec
        .arguments()
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.iter().any(|a| a == "--landlock"),
        "missing --landlock: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--seccomp" && w[1] == "true"),
        "missing --seccomp true: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--api-socket" && w[1] == "path=/run/cw/vm-1/api/upgrade-api.sock"),
        "missing --api-socket: {args:?}"
    );
}

#[test]
fn suppression_guard_arms_and_clears_on_drop() {
    let flag = Arc::new(AtomicBool::new(false));
    assert!(!flag.load(Ordering::Acquire));
    {
        let _guard = NetworkWorkerExitSuppressionGuard::arm(&flag);
        assert!(flag.load(Ordering::Acquire));
    }
    assert!(!flag.load(Ordering::Acquire));
}

#[test]
fn default_upgrade_drivers_keep_wirevm_pluggable_and_fail_closed_until_wired() {
    let ch = default_upgrade_driver(VmmUpgradeBackendKind::CloudHypervisor);
    assert_eq!(ch.backend_kind(), VmmUpgradeBackendKind::CloudHypervisor);
    assert_eq!(ch.transport_name(), "unix-sparse-precopy");
    assert!(ch.is_supported());

    let wirevm = default_upgrade_driver(VmmUpgradeBackendKind::Wirevm);
    assert_eq!(wirevm.backend_kind(), VmmUpgradeBackendKind::Wirevm);
    assert_eq!(wirevm.transport_name(), "memfd-vsock-fdpass");
    assert!(!wirevm.is_supported());
}

#[test]
fn validate_target_vmm_binary_enforces_root_confinement_no_symlinks_and_sha256() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let allowed_root = dir.path().join("runtime-cache");
    let bundle_dir = allowed_root.join("a".repeat(64));
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::set_permissions(&allowed_root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&bundle_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let real_bin = bundle_dir.join("cloud-hypervisor");
    let payload = b"cloud-hypervisor-v2-bytes";
    fs::write(&real_bin, payload).unwrap();
    fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o500)).unwrap();
    let expected_sha = format!("{:x}", Sha256::digest(payload));

    let roots = vec![allowed_root.clone()];
    let (validated, _fd, sha) = validate_target_vmm_binary(&real_bin, &expected_sha, &roots)
        .expect("confined regular executable with matching SHA-256 must pass");
    assert_eq!(validated, real_bin);
    assert_eq!(sha, expected_sha);

    // Leaf symlink must be rejected.
    let link_bin = bundle_dir.join("cloud-hypervisor-link");
    std::os::unix::fs::symlink(&real_bin, &link_bin).unwrap();
    assert!(matches!(
        validate_target_vmm_binary(&link_bin, &expected_sha, &roots),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));

    // Parent directory symlink inside allowed root must be rejected.
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::set_permissions(&outside_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let outside_bin = outside_dir.join("cloud-hypervisor");
    fs::write(&outside_bin, payload).unwrap();
    fs::set_permissions(&outside_bin, fs::Permissions::from_mode(0o500)).unwrap();
    let symlinked_bundle = allowed_root.join("b".repeat(64));
    std::os::unix::fs::symlink(&outside_dir, &symlinked_bundle).unwrap();
    assert!(matches!(
        validate_target_vmm_binary(
            &symlinked_bundle.join("cloud-hypervisor"),
            &expected_sha,
            &roots
        ),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));

    // Binary outside allowed roots must be rejected.
    assert!(matches!(
        validate_target_vmm_binary(&outside_bin, &expected_sha, &roots),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));

    // Empty allowed_roots, empty/malformed/mismatched SHA-256 must fail closed.
    assert!(matches!(
        validate_target_vmm_binary(&real_bin, &expected_sha, &[]),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));
    assert!(matches!(
        validate_target_vmm_binary(&real_bin, "", &roots),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));
    assert!(matches!(
        validate_target_vmm_binary(&real_bin, &"0".repeat(64), &roots),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));
    assert!(matches!(
        validate_target_vmm_binary(&real_bin, "not-a-sha256", &roots),
        Err(VmmUpgradeError::InvalidBinary(_))
    ));
}
