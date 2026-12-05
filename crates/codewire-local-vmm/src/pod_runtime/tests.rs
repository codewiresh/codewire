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
