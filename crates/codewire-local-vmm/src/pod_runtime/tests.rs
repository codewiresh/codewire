use std::os::unix::fs::PermissionsExt as _;

use super::*;

fn environment(overrides: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let mut values: Vec<(String, String)> = [
        ("CODEWIRE_VM_VCPUS", "2"),
        ("CODEWIRE_VM_MEMORY_MIB", "4096"),
        ("CODEWIRE_VM_STATE_DISK_MIB", "20480"),
        ("CODEWIRE_VM_EGRESS_MODE", "guest-carried"),
        ("CODEWIRE_WORKSPACE_INIT", "image"),
        ("CODEWIRE_VM_STATE", "new"),
        ("CODEWIRE_WORKSPACE_IMAGE", "registry.example/workspace:1"),
        (
            "CODEWIRE_IMAGE_DISK_ID",
            "674bf52f32a20f048b034d4b56e8280f6e6c81271212dbdbd8e0ad1be8d8f723",
        ),
        (
            "CODEWIRE_IMAGE_DISK_BUILD_ID",
            "0123456789abcdef0123456789abcdef",
        ),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    for (name, value) in overrides {
        values.retain(|(existing, _)| existing != name);
        if !value.is_empty() {
            values.push(((*name).to_owned(), (*value).to_owned()));
        }
    }
    move |name: &str| {
        values
            .iter()
            .find(|(existing, _)| existing == name)
            .map(|(_, value)| value.clone())
    }
}

/// Under `existing` a missing state disk fails the boot; under `new` it
/// is made. A disk already there is used either way.
#[test]
fn an_existing_sandbox_never_boots_without_its_state_disk() {
    let root = tempfile::tempdir().unwrap();
    assert!(matches!(
        admit_vm_state(root.path(), VmState::Existing),
        Err(PodRuntimeError::StateDiskMissing)
    ));
    admit_vm_state(root.path(), VmState::New).unwrap();
    let disk = crate::state::state_disk_path(root.path(), POD_VM_ID);
    fs::create_dir_all(disk.parent().unwrap()).unwrap();
    fs::write(&disk, b"").unwrap();
    admit_vm_state(root.path(), VmState::Existing).unwrap();
}

#[test]
fn an_index_pairs_only_when_it_is_the_named_one_and_selects_the_disks_manifest() {
    let manifest = "0e".repeat(32);
    let record = crate::image_disk::ImageDiskRecord {
        schema_version: 1,
        image_disk_id: String::new(),
        build_id: String::new(),
        format_version: 1,
        architecture: "amd64".to_owned(),
        manifest_sha256: manifest.clone(),
        disk_bytes: 4096,
        verity_data_blocks: None,
        verity_root_hash: None,
        verity_salt: None,
    };
    let directory = tempfile::tempdir().unwrap();
    let index = |architecture: &str| {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [
                {"digest": format!("sha256:{manifest}"),
                 "platform": {"os": "linux", "architecture": architecture}},
            ],
        }))
        .unwrap()
    };
    // No index: only the manifest digest itself pairs.
    assert!(!index_selects(directory.path(), &"22".repeat(32), &record).unwrap());
    let bytes = index("amd64");
    fs::write(directory.path().join(IMAGE_INDEX_NAME), &bytes).unwrap();
    let named = Sha256Value::calculate(&bytes).to_string();
    assert!(index_selects(directory.path(), &named, &record).unwrap());
    // Another digest than the index's own, or an index that selects the
    // manifest for another architecture, does not pair.
    assert!(!index_selects(directory.path(), &"22".repeat(32), &record).unwrap());
    let other = index("arm64");
    fs::write(directory.path().join(IMAGE_INDEX_NAME), &other).unwrap();
    let named = Sha256Value::calculate(&other).to_string();
    assert!(!index_selects(directory.path(), &named, &record).unwrap());
}

#[test]
fn the_disks_must_fit_the_volume() {
    let gib = 1024 * 1024 * 1024;
    let docker =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_DOCKER_DISK_MIB", "2048")]))
            .unwrap();
    // 20 GiB state + 2 GiB Docker + 4 GiB root.
    disks_fit(&docker, 26 * gib).unwrap();
    assert!(matches!(
        disks_fit(&docker, 26 * gib - 1),
        Err(PodRuntimeError::DisksExceedVolume { .. })
    ));
    let plain = PodSettings::from_environment(environment(&[])).unwrap();
    disks_fit(&plain, 24 * gib).unwrap();
    assert!(disks_fit(&plain, 24 * gib - 1).is_err());

    let scaled_root = PodSettings::from_environment(environment(&[
        ("CODEWIRE_VM_ROOT_DISK_MIB", "16384"),
        ("CODEWIRE_VM_DOCKER_DISK_MIB", "2048"),
    ]))
    .unwrap();
    // 20 GiB state + 2 GiB Docker + 16 GiB root = 38 GiB.
    disks_fit(&scaled_root, 38 * gib).unwrap();
    assert!(matches!(
        disks_fit(&scaled_root, 38 * gib - 1),
        Err(PodRuntimeError::DisksExceedVolume { .. })
    ));
}

#[test]
fn the_pod_settings_are_read_by_fixed_names_and_bounded() {
    let settings = PodSettings::from_environment(environment(&[])).unwrap();
    assert_eq!(settings.vcpus, 2);
    assert_eq!(settings.memory_mib, 4096);
    assert_eq!(settings.state_disk_bytes, 20480 * 1024 * 1024);
    assert_eq!(settings.root_disk_bytes, DEFAULT_ROOT_DISK_BYTES);
    let scaled_root =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_ROOT_DISK_MIB", "17120")]))
            .unwrap();
    assert_eq!(scaled_root.root_disk_bytes, 17120 * 1024 * 1024);
    let max_root =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_ROOT_DISK_MIB", "32768")]))
            .unwrap();
    assert_eq!(max_root.root_disk_bytes, 32768 * 1024 * 1024);
    assert_eq!(settings.egress_mode, EgressMode::GuestCarried);
    let broker =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_EGRESS_MODE", "broker")]))
            .unwrap();
    assert_eq!(broker.egress_mode, EgressMode::Broker);
    assert_eq!(
        broker.egress_mode.hosted(),
        codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker
    );
    // Docker is off unless the Pod sizes its disk.
    assert_eq!(settings.docker_disk_bytes, None);
    let docker =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_DOCKER_DISK_MIB", "2048")]))
            .unwrap();
    assert_eq!(docker.docker_disk_bytes, Some(2048 * 1024 * 1024));
    assert_eq!(
        settings.workspace_init,
        codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image
    );
    let systemd =
        PodSettings::from_environment(environment(&[("CODEWIRE_WORKSPACE_INIT", "systemd")]))
            .unwrap();
    assert_eq!(
        systemd.workspace_init,
        codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Systemd
    );
    assert_eq!(settings.vm_state, VmState::New);
    let existing =
        PodSettings::from_environment(environment(&[("CODEWIRE_VM_STATE", "existing")])).unwrap();
    assert_eq!(existing.vm_state, VmState::Existing);
    assert_eq!(settings.restore_generation, None);
    assert_eq!(settings.runtime_image_digest, None);
    let valid_digest = format!("sha256:{}", "a".repeat(64));
    let restoring = PodSettings::from_environment(environment(&[
        ("CODEWIRE_VM_RESTORE_GENERATION", "3"),
        ("CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST", &valid_digest),
    ]))
    .unwrap();
    assert_eq!(restoring.restore_generation, Some(3));
    assert_eq!(
        restoring.runtime_image_digest.as_deref(),
        Some(valid_digest.as_str())
    );
    for (name, value) in [
        ("CODEWIRE_VM_RESTORE_GENERATION", "0"),
        ("CODEWIRE_VM_RESTORE_GENERATION", "abc"),
        ("CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST", "sha256:short"),
        (
            "CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST",
            &format!("sha256:{}", "A".repeat(64)),
        ),
        ("CODEWIRE_VM_DOCKER_DISK_MIB", "lots"),
        ("CODEWIRE_VM_DOCKER_DISK_MIB", "512"),
        ("CODEWIRE_VM_ROOT_DISK_MIB", "lots"),
        ("CODEWIRE_VM_ROOT_DISK_MIB", "0"),
        ("CODEWIRE_VM_ROOT_DISK_MIB", "128"),
        ("CODEWIRE_VM_ROOT_DISK_MIB", "131073"),
        ("CODEWIRE_VM_VCPUS", "0"),
        ("CODEWIRE_VM_VCPUS", "33"),
        ("CODEWIRE_VM_MEMORY_MIB", "64"),
        ("CODEWIRE_VM_STATE_DISK_MIB", "lots"),
        ("CODEWIRE_IMAGE_DISK_ID", "../disk"),
        (
            "CODEWIRE_IMAGE_DISK_BUILD_ID",
            "ABCDEF0123456789abcdef0123456789",
        ),
        ("CODEWIRE_WORKSPACE_IMAGE", ""),
        // Missing or unknown: never defaulted.
        ("CODEWIRE_VM_EGRESS_MODE", ""),
        ("CODEWIRE_VM_EGRESS_MODE", "Broker"),
        ("CODEWIRE_VM_EGRESS_MODE", "Guest-carried"),
        ("CODEWIRE_VM_EGRESS_MODE", "direct"),
        ("CODEWIRE_WORKSPACE_INIT", ""),
        ("CODEWIRE_WORKSPACE_INIT", "Systemd"),
        ("CODEWIRE_WORKSPACE_INIT", "IMAGE"),
        ("CODEWIRE_WORKSPACE_INIT", "other"),
        ("CODEWIRE_VM_STATE", ""),
        ("CODEWIRE_VM_STATE", "New"),
        ("CODEWIRE_VM_STATE", "fresh"),
    ] {
        assert!(
            PodSettings::from_environment(environment(&[(name, value)])).is_err(),
            "{name}={value}"
        );
    }
}

/// A Pod carries no environment identity: nothing but the fixed names
/// is read, and an environment id in the Pod changes nothing.
#[test]
fn the_pod_names_no_environment() {
    let with_id = PodSettings::from_environment(environment(&[(
        "CODEWIRE_ENVIRONMENT_ID",
        "6f1f8f0e-3c39-4c1e-9a55-0d2d0d7c2a11",
    )]))
    .unwrap();
    assert_eq!(
        with_id,
        PodSettings::from_environment(environment(&[])).unwrap()
    );
    assert!(!POD_VM_ID.is_nil());
}

/// The workspace image is named by the manifest digest its disk's
/// record carries, and nothing else pairs with that disk.
#[test]
fn the_workspace_image_pairs_with_its_disk_by_manifest_digest() {
    let digest = "a".repeat(64);
    assert_eq!(
        workspace_image_manifest(&format!("registry.example/workspace@sha256:{digest}")),
        Some(digest.as_str())
    );
    for reference in [
        "registry.example/workspace:1".to_owned(),
        format!("registry.example/workspace@sha256:{}", "A".repeat(64)),
        format!("registry.example/workspace@sha256:{}", "a".repeat(63)),
        format!("registry.example/workspace@sha512:{digest}"),
    ] {
        assert_eq!(workspace_image_manifest(&reference), None, "{reference}");
    }
}

#[test]
fn each_boot_has_a_new_generation() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(next_generation(root.path()).unwrap(), 1);
    assert_eq!(next_generation(root.path()).unwrap(), 2);
    fs::write(root.path().join(GENERATION_NAME), b"not a number").unwrap();
    assert!(next_generation(root.path()).is_err());
}

fn write_persisted_state_with_generation(engine_root: &Path, generation: u64) {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let engine = PrivateRoot::open(engine_root).unwrap();
    let paths = crate::state::VmPaths::create(&engine, POD_VM_ID).unwrap();
    fs::create_dir_all(paths.state_disk.parent().unwrap()).unwrap();
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&paths.state_disk)
        .unwrap();
    f.set_len(crate::state::MINIMUM_STATE_DISK_BYTES).unwrap();
    let mut sb = [0_u8; 1024];
    sb[0x38..0x3a].copy_from_slice(&0xEF53_u16.to_le_bytes());
    sb[0x68..0x78].copy_from_slice(Uuid::new_v4().as_bytes());
    f.seek(SeekFrom::Start(1024)).unwrap();
    f.write_all(&sb).unwrap();
    f.sync_all().unwrap();
    fs::set_permissions(&paths.state_disk, fs::Permissions::from_mode(0o600)).unwrap();
    let gen_a = "a".repeat(64);
    crate::state::RootGenerationPaths::create(&paths, &gen_a).unwrap();
    let state_id = crate::state::StateDiskIdentity::capture(&paths.state_disk).unwrap();
    let persisted = crate::state::PersistedVmState {
        schema_version: crate::state::PERSISTED_STATE_SCHEMA_VERSION,
        vm_id: POD_VM_ID,
        generation,
        vsock_cid: 7,
        daemon_vsock_port: 7_777,
        phase: crate::state::VmPhase::Starting,
        process: crate::host::process::ProcessIdentity::capture(std::process::id()).unwrap(),
        state_disk: state_id,
        docker_disk: None,
        root_generation: Some(gen_a),
        root_disk: None,
        unified_disk: true,
        cw_runtime_disk: None,
        cw_runtime_moved_from_generation: None,
        intercept: false,
        api_socket: None,
        vsock_socket: None,
    };
    persisted.write_atomic(&paths.state_file).unwrap();
}

#[test]
fn generation_advances_beyond_restore_source_and_persisted_state() {
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = PrivateRoot::create(&temp.path().join("runtime")).unwrap();

    // Golden-snapshot boot with source_generation = 1 must allocate 2 and
    // persist 2 so the next cold restart (e.g. replace_vm after disk growth)
    // advances to 3 instead of reusing 2.
    assert_eq!(next_generation_after(engine.path(), 1).unwrap(), 2);
    assert_eq!(
        fs::read_to_string(engine.path().join(GENERATION_NAME))
            .unwrap()
            .trim(),
        "2"
    );
    write_persisted_state_with_generation(engine.path(), 2);
    assert_eq!(next_generation(engine.path()).unwrap(), 3);
    assert_eq!(next_generation(engine.path()).unwrap(), 4);
}

#[test]
fn next_generation_recovers_when_counter_lags_behind_persisted_state() {
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = PrivateRoot::create(&temp.path().join("runtime")).unwrap();

    // Reproduce pre-fix VM state: pod-generation stayed at 1 while state.json
    // recorded generation 2 from a golden-snapshot boot.
    fs::write(engine.path().join(GENERATION_NAME), "1\n").unwrap();
    write_persisted_state_with_generation(engine.path(), 2);

    assert_eq!(next_generation(engine.path()).unwrap(), 3);
    assert_eq!(
        fs::read_to_string(engine.path().join(GENERATION_NAME))
            .unwrap()
            .trim(),
        "3"
    );
}

#[test]
fn ensure_generation_at_least_persists_floor_and_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = PrivateRoot::create(&temp.path().join("runtime")).unwrap();

    let first = next_generation(engine.path()).unwrap();
    assert_eq!(first, 1);
    let bumped = ensure_generation_at_least(engine.path(), first, 5).unwrap();
    assert_eq!(bumped, 5);
    assert_eq!(
        fs::read_to_string(engine.path().join(GENERATION_NAME))
            .unwrap()
            .trim(),
        "5"
    );
    assert_eq!(ensure_generation_at_least(engine.path(), 5, 3).unwrap(), 5);
    assert_eq!(next_generation(engine.path()).unwrap(), 6);

    // Overflow fails closed.
    assert!(matches!(
        next_generation_after(engine.path(), u64::MAX),
        Err(PodRuntimeError::BootCounter)
    ));

    // Symlink at pod-generation fails closed.
    let target = temp.path().join("external");
    fs::write(&target, "99\n").unwrap();
    fs::remove_file(engine.path().join(GENERATION_NAME)).unwrap();
    std::os::unix::fs::symlink(&target, engine.path().join(GENERATION_NAME)).unwrap();
    assert!(matches!(
        next_generation(engine.path()),
        Err(PodRuntimeError::BootCounter)
    ));

    // Corrupt persisted state.json fails closed.
    fs::remove_file(engine.path().join(GENERATION_NAME)).unwrap();
    let paths = crate::state::VmPaths::create(&engine, POD_VM_ID).unwrap();
    fs::write(&paths.state_file, b"{corrupt").unwrap();
    fs::set_permissions(&paths.state_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        next_generation(engine.path()),
        Err(PodRuntimeError::State(_))
    ));
}

#[test]
fn udp_peers_parser_accepts_valid_literals_and_fails_closed_on_invalid_entries() {
    let own = [std::net::Ipv4Addr::new(10, 92, 0, 5)];
    // Empty string disables the bridge cleanly.
    assert_eq!(hosted::parse_udp_peers_with_own("", &own).unwrap(), vec![]);
    // Valid literal IPv4:port pairs are sorted and deduplicated.
    assert_eq!(
        hosted::parse_udp_peers_with_own(
            "203.0.113.40:41641,198.51.100.35:41641,198.51.100.35:41641",
            &own
        )
        .unwrap(),
        vec![
            "198.51.100.35:41641".parse().unwrap(),
            "203.0.113.40:41641".parse().unwrap(),
        ]
    );
    // Up to MAX_UDP_BRIDGE_PEERS (8) unique entries pass; 9 fail closed.
    let eight = (1..=8)
        .map(|n| format!("198.51.100.{n}:41641"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        hosted::parse_udp_peers_with_own(&eight, &own)
            .unwrap()
            .len(),
        8
    );
    let nine = (1..=9)
        .map(|n| format!("198.51.100.{n}:41641"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(hosted::parse_udp_peers_with_own(&nine, &own).is_err());

    for bad in [
        ",",
        "198.51.100.35:41641,",
        ",198.51.100.35:41641",
        "198.51.100.35:41641,,203.0.113.40:41641",
        " 198.51.100.35:41641",
        "198.51.100.35:0",
        "0.0.0.0:41641",
        "127.0.0.1:41641",
        "169.254.169.254:41641",
        "224.0.0.1:41641",
        "255.255.255.255:41641",
        "[2001:db8::1]:41641",
        "relay.example.invalid:41641",
        "10.92.0.5:41641", // Pod's own interface address
    ] {
        assert!(
            hosted::parse_udp_peers_with_own(bad, &own).is_err(),
            "must reject {bad:?}"
        );
    }

    // Unset or empty in PodSettings disables the bridge; malformed fails closed.
    let unset = PodSettings::from_environment(environment(&[])).unwrap();
    assert!(unset.udp_peers.is_empty());
    let empty =
        PodSettings::from_environment(environment(&[("CODEWIRE_POD_UDP_PEERS", "")])).unwrap();
    assert!(empty.udp_peers.is_empty());
    let set = PodSettings::from_environment(environment(&[(
        "CODEWIRE_POD_UDP_PEERS",
        "198.51.100.35:41641",
    )]))
    .unwrap();
    assert_eq!(set.udp_peers, vec!["198.51.100.35:41641".parse().unwrap()]);
    assert!(
        PodSettings::from_environment(environment(&[(
            "CODEWIRE_POD_UDP_PEERS",
            "127.0.0.1:41641",
        )]))
        .is_err()
    );
}

#[test]
fn oci_pull_settings_require_broker_and_allow_auto_init() {
    let valid = PodSettings::from_environment(environment(&[
        ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
        ("CODEWIRE_VM_EGRESS_MODE", "broker"),
        ("CODEWIRE_WORKSPACE_INIT", "auto"),
        ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
        ("CODEWIRE_IMAGE_DISK_ID", ""),
        ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
    ]))
    .unwrap();
    assert_eq!(valid.image_source, PodImageSource::OciPull);
    assert_eq!(
        valid.workspace_init,
        codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Auto
    );

    // Pre-built image-disk refuses workspace_init=auto.
    assert!(matches!(
        PodSettings::from_environment(environment(&[("CODEWIRE_WORKSPACE_INIT", "auto")])),
        Err(PodRuntimeError::Setting("CODEWIRE_WORKSPACE_INIT"))
    ));

    // oci-pull refuses guest-carried egress mode.
    assert!(matches!(
        PodSettings::from_environment(environment(&[
            ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
            ("CODEWIRE_VM_EGRESS_MODE", "guest-carried"),
            ("CODEWIRE_WORKSPACE_INIT", "auto"),
            ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
        ])),
        Err(PodRuntimeError::Setting("CODEWIRE_VM_EGRESS_MODE"))
    ));

    // Unknown CODEWIRE_IMAGE_SOURCE fails closed.
    assert!(matches!(
        PodSettings::from_environment(environment(&[("CODEWIRE_IMAGE_SOURCE", "local-tar")])),
        Err(PodRuntimeError::Setting("CODEWIRE_IMAGE_SOURCE"))
    ));
}

#[test]
fn custom_image_disk_admits_only_sealed_readonly_disk_and_matching_record() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let build_id = "0123456789abcdef0123456789abcdef";
    let disk_path = dir.path().join("image.raw");
    let record_path = dir.path().join("record.json");
    fs::write(&disk_path, vec![0_u8; 4096]).unwrap();
    let record = crate::image_disk::CustomImageDiskRecord {
        format_version: crate::image_disk::IMAGE_DISK_FORMAT_VERSION,
        build_id: build_id.to_owned(),
        image_reference: "docker.io/library/alpine:3.21".to_owned(),
        disk_bytes: 4096,
        erofs_layers: Vec::new(),
    };
    fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();

    // Writable disk (0600) is refused.
    fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(crate::image_disk::admit_custom(dir.path(), Some(build_id)).is_err());

    // Sealed read-only disk (0400) is admitted.
    fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o400)).unwrap();
    let admitted = crate::image_disk::admit_custom(dir.path(), Some(build_id)).unwrap();
    assert_eq!(admitted.record, record);

    // Mismatched expected build id fails closed.
    assert!(
        crate::image_disk::admit_custom(dir.path(), Some("fedcba9876543210fedcba9876543210"))
            .is_err()
    );
}

#[test]
fn detect_hosted_disk_layout_distinguishes_new_unified_existing_unified_legacy_and_hybrid() {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let write_fake_ext4 = |path: &Path| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        f.set_len(crate::state::MINIMUM_STATE_DISK_BYTES).unwrap();
        let mut sb = [0_u8; 1024];
        sb[0x38..0x3a].copy_from_slice(&0xEF53_u16.to_le_bytes());
        sb[0x68..0x78].copy_from_slice(Uuid::new_v4().as_bytes());
        f.seek(SeekFrom::Start(1024)).unwrap();
        f.write_all(&sb).unwrap();
        f.sync_all().unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    // 1. Brand-new volume -> Unified.
    let fresh = tempfile::tempdir().unwrap();
    fs::set_permissions(fresh.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        detect_hosted_disk_layout(fresh.path(), POD_VM_ID).unwrap(),
        HostedVolumeLayout::Unified
    );

    // 2. Existing unified volume (state.raw + empty generation dir + unified state.json) -> Unified.
    let unified = tempfile::tempdir().unwrap();
    fs::set_permissions(unified.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = PrivateRoot::create(&unified.path().join("runtime")).unwrap();
    let paths = crate::state::VmPaths::create(&engine, POD_VM_ID).unwrap();
    write_fake_ext4(&paths.state_disk);
    let gen_a = "a".repeat(64);
    crate::state::RootGenerationPaths::create(&paths, &gen_a).unwrap();
    let state_id = crate::state::StateDiskIdentity::capture(&paths.state_disk).unwrap();
    let persisted_unified = crate::state::PersistedVmState {
        schema_version: crate::state::PERSISTED_STATE_SCHEMA_VERSION,
        vm_id: POD_VM_ID,
        generation: 1,
        vsock_cid: 7,
        daemon_vsock_port: 7_777,
        phase: crate::state::VmPhase::Starting,
        process: crate::host::process::ProcessIdentity::capture(std::process::id()).unwrap(),
        state_disk: state_id.clone(),
        docker_disk: None,
        root_generation: Some(gen_a.clone()),
        root_disk: None,
        unified_disk: true,
        cw_runtime_disk: None,
        cw_runtime_moved_from_generation: None,
        intercept: false,
        api_socket: None,
        vsock_socket: None,
    };
    persisted_unified.write_atomic(&paths.state_file).unwrap();
    assert_eq!(
        detect_hosted_disk_layout(engine.path(), POD_VM_ID).unwrap(),
        HostedVolumeLayout::Unified
    );

    // 3. Hybrid volume (unified state.json + stray docker.raw or root.raw) fails closed.
    write_fake_ext4(&paths.docker_disk);
    assert!(matches!(
        detect_hosted_disk_layout(engine.path(), POD_VM_ID),
        Err(PodRuntimeError::ConflictingDiskLayout)
    ));
    fs::remove_file(&paths.docker_disk).unwrap();

    let gen_root_raw = paths.generations_dir.join(&gen_a).join("root.raw");
    write_fake_ext4(&gen_root_raw);
    assert!(matches!(
        detect_hosted_disk_layout(engine.path(), POD_VM_ID),
        Err(PodRuntimeError::ConflictingDiskLayout)
    ));
    fs::remove_file(&gen_root_raw).unwrap();

    // 4. Legacy volume with root.raw only (no docker.raw, no state.json) -> Legacy.
    let legacy_no_docker = tempfile::tempdir().unwrap();
    fs::set_permissions(legacy_no_docker.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine_l1 = PrivateRoot::create(&legacy_no_docker.path().join("runtime")).unwrap();
    let paths_l1 = crate::state::VmPaths::create(&engine_l1, POD_VM_ID).unwrap();
    write_fake_ext4(&paths_l1.state_disk);
    let old_gen = "1".repeat(64);
    let old_root = crate::state::RootGenerationPaths::create(&paths_l1, &old_gen).unwrap();
    write_fake_ext4(&old_root.root_disk);
    assert_eq!(
        detect_hosted_disk_layout(engine_l1.path(), POD_VM_ID).unwrap(),
        HostedVolumeLayout::Legacy
    );

    // 5. Legacy volume with legacy state.json (no `unified_disk` key) -> Legacy.
    let mut persisted_legacy = persisted_unified;
    persisted_legacy.unified_disk = false;
    persisted_legacy.root_disk = Some(state_id);
    persisted_legacy.write_atomic(&paths_l1.state_file).unwrap();
    assert_eq!(
        detect_hosted_disk_layout(engine_l1.path(), POD_VM_ID).unwrap(),
        HostedVolumeLayout::Legacy
    );

    // 6. Symlinked docker.raw fails closed.
    let linked = tempfile::tempdir().unwrap();
    fs::set_permissions(linked.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine_sym = PrivateRoot::create(&linked.path().join("runtime")).unwrap();
    let paths_sym = crate::state::VmPaths::create(&engine_sym, POD_VM_ID).unwrap();
    let outside = linked.path().join("outside.raw");
    fs::write(&outside, b"x").unwrap();
    symlink(&outside, &paths_sym.docker_disk).unwrap();
    assert!(matches!(
        detect_hosted_disk_layout(engine_sym.path(), POD_VM_ID),
        Err(PodRuntimeError::ConflictingDiskLayout)
    ));
}

#[test]
fn boot_request_provisions_unified_single_disk_for_new_pvc_and_preserves_legacy_three_disk_pvc() {
    use std::os::unix::fs::PermissionsExt as _;

    if crate::host::e2fsprogs("mkfs.ext4").is_none() {
        return;
    }
    let mib = 1024 * 1024_u64;
    let settings = PodSettings {
        vcpus: 2,
        memory_mib: 512,
        state_disk_bytes: 256 * mib,
        root_disk_bytes: 256 * mib,
        docker_disk_bytes: Some(1024 * mib),
        workspace_image: format!("registry.example/workspace@sha256:{}", "a".repeat(64)),
        image_source: PodImageSource::ImageDisk {
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
        },
        platform_peers: vec!["10.96.0.10:8089".parse().unwrap()],
        udp_peers: Vec::new(),
        vm_state: VmState::New,
        egress_mode: EgressMode::Broker,
        workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image,
        restore_generation: None,
        runtime_image_digest: None,
        oci_pull_only: false,
        workspace_block_device: None,
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };
    assert_eq!(settings.unified_disk_bytes(), 1536 * mib);

    let make_image = |build_byte: u8| {
        AdmittedImage::Published {
        architecture: SetupArchitecture::Amd64,
        manifest_sha256: Sha256Value::parse_hex(&"a".repeat(64)).unwrap(),
        image_disk_id: "1".repeat(64),
        build_id_hex: format!("{build_byte:02x}").repeat(16),
        build_id: [build_byte; 16],
        config_json: br#"{"architecture":"amd64","os":"linux","config":{"User":"1000:1000","WorkingDir":"/workspace","Cmd":["/bin/sh"]}}"#.to_vec(),
        project_json: br#"{"image":"registry.example/workspace"}"#.to_vec(),
    }
    };
    let image_v1 = make_image(0x22);
    let gen_v1 = storage_generation_for_image(&image_v1).unwrap();
    let paths = PodPaths::default();

    // Brand-new PVC -> provisions ONLY unified state.raw of size unified_disk_bytes.
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = ensure_private_dir(&temp.path().join("runtime")).unwrap();
    let req1 = boot_request(
        &settings,
        &paths,
        &engine,
        &image_v1,
        "c".repeat(64),
        None,
        false,
    )
    .unwrap();
    assert!(req1.unified_disk);
    assert_eq!(req1.state_disk_bytes, settings.unified_disk_bytes());
    assert_eq!(req1.root_disk_bytes, 0);
    assert_eq!(req1.docker_disk_bytes, settings.docker_disk_bytes);
    assert!(
        req1.setup.is_some(),
        "first unified boot must carry setup.raw"
    );

    let state_raw = crate::state::state_disk_path(&engine, POD_VM_ID);
    assert_eq!(
        fs::metadata(&state_raw).unwrap().len(),
        settings.unified_disk_bytes()
    );
    assert!(!state_raw.with_file_name("docker.raw").exists());
    let gen_v1_dir = engine
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("generations")
        .join(&gen_v1);
    assert!(!gen_v1_dir.join("root.raw").exists());
    assert!(gen_v1_dir.join("setup.raw").exists());

    // Simulate readiness discarding setup.raw -> second boot replays without setup.raw.
    fs::remove_file(gen_v1_dir.join("setup.raw")).unwrap();
    let req2 = boot_request(
        &settings,
        &paths,
        &engine,
        &image_v1,
        "c".repeat(64),
        None,
        false,
    )
    .unwrap();
    assert!(req2.unified_disk);
    assert!(req2.setup.is_none());

    // Image build upgrade -> new generation gets setup.raw while staying unified.
    let image_v2 = make_image(0x33);
    let req3 = boot_request(
        &settings,
        &paths,
        &engine,
        &image_v2,
        "c".repeat(64),
        None,
        false,
    )
    .unwrap();
    assert!(req3.unified_disk);
    assert!(
        req3.setup.is_some(),
        "new image build must supply setup.raw"
    );

    // Pre-existing legacy 3-disk PVC -> stays Legacy and preserves all 3 disks.
    let legacy_temp = tempfile::tempdir().unwrap();
    fs::set_permissions(legacy_temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let legacy_engine = ensure_private_dir(&legacy_temp.path().join("runtime")).unwrap();
    ensure_empty_state_disk(&legacy_engine, POD_VM_ID, settings.state_disk_bytes).unwrap();
    crate::workspace::ensure_docker_data_disk(
        &legacy_engine,
        POD_VM_ID,
        settings.docker_disk_bytes.unwrap(),
    )
    .unwrap();
    ensure_empty_root_generation(&legacy_engine, POD_VM_ID, &gen_v1, settings.root_disk_bytes)
        .unwrap();

    let legacy_req = boot_request(
        &settings,
        &paths,
        &legacy_engine,
        &image_v1,
        "c".repeat(64),
        None,
        false,
    )
    .unwrap();
    assert!(!legacy_req.unified_disk);
    assert_eq!(legacy_req.state_disk_bytes, settings.state_disk_bytes);
    assert_eq!(legacy_req.root_disk_bytes, settings.root_disk_bytes);
    assert_eq!(legacy_req.docker_disk_bytes, settings.docker_disk_bytes);
    assert!(legacy_req.setup.is_none());
}

#[test]
fn oci_pull_only_requires_oci_pull_new_state_and_no_restore_generation() {
    let valid = PodSettings::from_environment(environment(&[
        ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
        ("CODEWIRE_VM_EGRESS_MODE", "broker"),
        ("CODEWIRE_VM_STATE", "new"),
        ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
        ("CODEWIRE_IMAGE_DISK_ID", ""),
        ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
        ("CODEWIRE_OCI_PULL_ONLY", "true"),
    ]))
    .unwrap();
    assert!(valid.oci_pull_only);

    let default_false = PodSettings::from_environment(environment(&[
        ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
        ("CODEWIRE_VM_EGRESS_MODE", "broker"),
        ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
        ("CODEWIRE_IMAGE_DISK_ID", ""),
        ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
    ]))
    .unwrap();
    assert!(!default_false.oci_pull_only);

    // Rejected on disk image source.
    assert!(matches!(
        PodSettings::from_environment(environment(&[("CODEWIRE_OCI_PULL_ONLY", "true")])),
        Err(PodRuntimeError::Setting("CODEWIRE_OCI_PULL_ONLY"))
    ));

    // Rejected on existing VM state.
    assert!(matches!(
        PodSettings::from_environment(environment(&[
            ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
            ("CODEWIRE_VM_EGRESS_MODE", "broker"),
            ("CODEWIRE_VM_STATE", "existing"),
            ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
            ("CODEWIRE_IMAGE_DISK_ID", ""),
            ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
            ("CODEWIRE_OCI_PULL_ONLY", "true"),
        ])),
        Err(PodRuntimeError::Setting("CODEWIRE_OCI_PULL_ONLY"))
    ));

    // Rejected with restore generation.
    assert!(matches!(
        PodSettings::from_environment(environment(&[
            ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
            ("CODEWIRE_VM_EGRESS_MODE", "broker"),
            ("CODEWIRE_VM_STATE", "new"),
            ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
            ("CODEWIRE_IMAGE_DISK_ID", ""),
            ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
            (
                codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV,
                "1"
            ),
            (codewire_daemon_proto::POD_RUNTIME_OCI_PULL_ONLY_ENV, "true"),
        ])),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_OCI_PULL_ONLY_ENV
        ))
    ));

    // Rejected on invalid boolean value.
    assert!(matches!(
        PodSettings::from_environment(environment(&[
            ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
            ("CODEWIRE_VM_EGRESS_MODE", "broker"),
            ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
            ("CODEWIRE_IMAGE_DISK_ID", ""),
            ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
            ("CODEWIRE_OCI_PULL_ONLY", "yes"),
        ])),
        Err(PodRuntimeError::Setting("CODEWIRE_OCI_PULL_ONLY"))
    ));
}

#[test]
fn workspace_block_device_setting_validates_path_and_rejects_oci_pull() {
    let block = PodSettings::from_environment(environment(&[(
        codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
        codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH,
    )]))
    .unwrap();
    assert_eq!(
        block.workspace_block_device,
        Some(PathBuf::from("/dev/codewire-workspace"))
    );

    let default_fs = PodSettings::from_environment(environment(&[])).unwrap();
    assert_eq!(default_fs.workspace_block_device, None);

    for invalid in ["relative/dev", "/dev/../etc/passwd", "/dev/./block"] {
        assert!(matches!(
            PodSettings::from_environment(environment(&[(
                codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
                invalid,
            )])),
            Err(PodRuntimeError::Setting(
                codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV
            ))
        ));
    }

    assert!(matches!(
        PodSettings::from_environment(environment(&[
            ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
            ("CODEWIRE_VM_EGRESS_MODE", "broker"),
            ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
            ("CODEWIRE_IMAGE_DISK_ID", ""),
            ("CODEWIRE_IMAGE_DISK_BUILD_ID", ""),
            (
                codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
                "/dev/codewire-workspace",
            ),
        ])),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV
        ))
    ));
}

#[test]
fn ensure_block_state_disk_formats_new_and_fails_closed_on_unformatted_existing() {
    let dir = tempfile::tempdir().unwrap();
    let engine_root = ensure_private_dir(&dir.path().join("runtime")).unwrap();
    let block_file = dir.path().join("workspace.blk");
    let size_bytes = 256 * 1024 * 1024_u64;
    let file = std::fs::File::create(&block_file).unwrap();
    file.set_len(size_bytes).unwrap();
    drop(file);

    // Unformatted device under Existing must fail closed without formatting.
    let err = crate::workspace::ensure_block_state_disk(&engine_root, POD_VM_ID, &block_file, true)
        .expect_err("unformatted block device must fail closed under VmState::Existing");
    assert!(matches!(
        err,
        crate::workspace::WorkspaceError::State(crate::state::StateError::InvalidExt4(_))
    ));

    // Under New, formats ext4 directly on the block device.
    let formatted_bytes =
        crate::workspace::ensure_block_state_disk(&engine_root, POD_VM_ID, &block_file, false)
            .expect("format new block device");
    assert_eq!(formatted_bytes, size_bytes);
    let first_id = crate::state::StateDiskIdentity::capture_block_device(&block_file).unwrap();

    // Under Existing, admits the formatted block device without reformatting.
    let existing_bytes =
        crate::workspace::ensure_block_state_disk(&engine_root, POD_VM_ID, &block_file, true)
            .expect("admit formatted block device");
    assert_eq!(existing_bytes, size_bytes);
    let second_id = crate::state::StateDiskIdentity::capture_block_device(&block_file).unwrap();
    assert_eq!(first_id.filesystem_uuid, second_id.filesystem_uuid);
}

#[test]
fn boot_request_preserves_docker_disk_bytes_on_raw_block_unified_layout() {
    use std::os::unix::fs::PermissionsExt as _;

    if crate::host::e2fsprogs("mkfs.ext4").is_none() {
        return;
    }
    let mib = 1024 * 1024_u64;
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let engine = ensure_private_dir(&temp.path().join("runtime")).unwrap();
    let block_file = temp.path().join("workspace.blk");
    let block_bytes = 256 * mib;
    let file = std::fs::File::create(&block_file).unwrap();
    file.set_len(block_bytes).unwrap();
    drop(file);

    let settings = PodSettings {
        vcpus: 2,
        memory_mib: 512,
        state_disk_bytes: 256 * mib,
        root_disk_bytes: 256 * mib,
        docker_disk_bytes: Some(1024 * mib),
        workspace_image: format!("registry.example/workspace@sha256:{}", "a".repeat(64)),
        image_source: PodImageSource::ImageDisk {
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
        },
        platform_peers: vec!["10.96.0.10:8089".parse().unwrap()],
        udp_peers: Vec::new(),
        vm_state: VmState::New,
        egress_mode: EgressMode::Broker,
        workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image,
        restore_generation: None,
        runtime_image_digest: None,
        oci_pull_only: false,
        workspace_block_device: Some(block_file.clone()),
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };
    let image = AdmittedImage::Published {
        architecture: SetupArchitecture::Amd64,
        manifest_sha256: Sha256Value::parse_hex(&"a".repeat(64)).unwrap(),
        image_disk_id: "1".repeat(64),
        build_id_hex: "22".repeat(16),
        build_id: [0x22; 16],
        config_json: br#"{"architecture":"amd64","os":"linux","config":{"User":"1000:1000","WorkingDir":"/workspace","Cmd":["/bin/sh"]}}"#.to_vec(),
        project_json: br#"{"image":"registry.example/workspace"}"#.to_vec(),
    };
    let gen_id = storage_generation_for_image(&image).unwrap();
    let paths = PodPaths::default();

    let req = boot_request(
        &settings,
        &paths,
        &engine,
        &image,
        "c".repeat(64),
        None,
        false,
    )
    .unwrap();
    assert!(req.unified_disk);
    assert_eq!(req.state_disk_bytes, block_bytes);
    assert_eq!(req.root_disk_bytes, 0);
    assert_eq!(req.state_disk_block_device, Some(block_file));
    assert_eq!(req.docker_disk_bytes, settings.docker_disk_bytes);
    assert!(req.setup.is_some());

    let state_raw = crate::state::state_disk_path(&engine, POD_VM_ID);
    assert!(!state_raw.exists());
    assert!(!state_raw.with_file_name("docker.raw").exists());
    let gen_dir = engine
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("generations")
        .join(&gen_id);
    assert!(!gen_dir.join("root.raw").exists());
    assert!(gen_dir.join("setup.raw").exists());
}
