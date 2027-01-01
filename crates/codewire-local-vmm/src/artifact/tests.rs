use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

fn write_artifact(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn spec(path: &str, bytes: &[u8]) -> ArtifactSpec {
    ArtifactSpec {
        path: path.into(),
        size: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        architecture: ArtifactArchitecture::host().unwrap(),
    }
}

fn lock_json() -> Vec<u8> {
    let architecture = ArtifactArchitecture::host().unwrap();
    serde_json::to_vec(&ArtifactLock::for_test(
        ArtifactSpec {
            path: "cloud-hypervisor".into(),
            size: 1,
            sha256: "a".repeat(64),
            architecture,
        },
        ArtifactSpec {
            path: "kernel".into(),
            size: 1,
            sha256: "b".repeat(64),
            architecture,
        },
        ArtifactSpec {
            path: "initramfs".into(),
            size: 1,
            sha256: "c".repeat(64),
            architecture,
        },
    ))
    .unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn version_probe_accepts_exact_v54_release_output_only() {
    for accepted in [
        b"cloud-hypervisor v55.0".as_slice(),
        b"cloud-hypervisor v55.0\n".as_slice(),
        b"cloud-hypervisor v55.0.0".as_slice(),
        b"cloud-hypervisor v55.0.0\n".as_slice(),
    ] {
        assert!(expected_cloud_hypervisor_version_output(accepted));
    }
    for rejected in [
        b"cloud-hypervisor v53.0\n".as_slice(),
        b"cloud-hypervisor v54.1".as_slice(),
        b"cloud-hypervisor v55.0\nMigration Protocol Versions: 0\n".as_slice(),
        b"cloud-hypervisor v55.0\nunexpected\n".as_slice(),
    ] {
        assert!(!expected_cloud_hypervisor_version_output(rejected));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn virtiofsd_version_probe_accepts_only_the_pinned_release() {
    for accepted in [
        b"virtiofsd 1.14.0".as_slice(),
        b"virtiofsd 1.14.0\n".as_slice(),
    ] {
        assert!(expected_virtiofsd_version_output(accepted));
    }
    for rejected in [
        b"virtiofsd 1.13.2".as_slice(),
        b"virtiofsd 1.14.0\nunexpected\n".as_slice(),
    ] {
        assert!(!expected_virtiofsd_version_output(rejected));
    }
}

#[test]
fn lock_rejects_unknown_fields() {
    let value = serde_json::json!({
        "schema_version": 1,
        "cloud_hypervisor": {
            "path": "cloud-hypervisor",
            "size": 1,
            "sha256": "a".repeat(64),
            "architecture": "x86_64",
            "version": "v55.0",
            "surprise": true
        },
        "kernel": {
            "path": "kernel",
            "size": 1,
            "sha256": "b".repeat(64),
            "architecture": "x86_64"
        },
        "initramfs": {
            "path": "initramfs",
            "size": 1,
            "sha256": "c".repeat(64),
            "architecture": "x86_64"
        }
    });
    assert!(serde_json::from_value::<ArtifactLock>(value).is_err());
}

#[test]
fn lock_read_is_dirfd_confined_and_exactly_read_only() {
    let staging = tempfile::tempdir().unwrap();
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock = staging.path().join("artifacts.lock.json");
    std::fs::write(&lock, lock_json()).unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o400)).unwrap();
    ArtifactLock::read(&lock).unwrap();

    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        ArtifactLock::read(&lock),
        Err(ArtifactError::ConfinedPath(PathError::UnsafeFile(_)))
    ));

    std::fs::remove_file(&lock).unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path().join("outside-lock.json");
    std::fs::write(&outside, lock_json()).unwrap();
    symlink(&outside, &lock).unwrap();
    #[cfg(target_os = "linux")]
    assert!(matches!(
        ArtifactLock::read(&lock),
        Err(ArtifactError::ConfinedPath(PathError::Openat2 { .. }))
    ));
    #[cfg(target_os = "macos")]
    assert!(matches!(
        ArtifactLock::read(&lock),
        Err(ArtifactError::ConfinedPath(_))
    ));
}

#[test]
fn helper_header_admits_only_a_thin_arm64_executable() {
    let header = |magic: u32, cpu: u32, file_type: u32| {
        let mut bytes = Vec::new();
        for word in [magic, cpu, 0, file_type] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes
    };
    assert!(valid_arm64_macho_header(&header(
        0xfeed_facf,
        0x0100_000c,
        2
    )));
    // x86_64, a dylib, a universal (fat) header and a short read.
    assert!(!valid_arm64_macho_header(&header(
        0xfeed_facf,
        0x0100_0007,
        2
    )));
    assert!(!valid_arm64_macho_header(&header(
        0xfeed_facf,
        0x0100_000c,
        6
    )));
    assert!(!valid_arm64_macho_header(&header(
        0xbeba_feca,
        0x0100_000c,
        2
    )));
    assert!(!valid_arm64_macho_header(
        &header(0xfeed_facf, 0x0100_000c, 2)[..12]
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn a_runtime_packed_before_dumpe2fs_keeps_its_lock_bytes_and_generation() {
    let current = ArtifactLock::for_test(
        spec("codewire-vz-runner", b"helper"),
        spec("kernel", b"kernel"),
        spec("initramfs", b"initramfs"),
    );
    let mut older = current.clone();
    older.e2fsprogs.dumpe2fs = None;

    // An older lock names no dumpe2fs, decodes, and re-encodes to the same
    // bytes, so its generation and the store's record of it still match.
    let bytes = older.canonical_json().unwrap();
    assert!(
        !String::from_utf8(bytes.clone())
            .unwrap()
            .contains("dumpe2fs")
    );
    let decoded: ArtifactLock = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, older);
    assert_eq!(decoded.canonical_json().unwrap(), bytes);
    assert_ne!(older.generation().unwrap(), current.generation().unwrap());

    // dumpe2fs joins the executables after debugfs only when it is locked.
    let names = |lock: &ArtifactLock| {
        lock.executables()
            .into_iter()
            .map(|spec| spec.path.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let mut expected = vec![
        "codewire-vz-runner",
        "mkfs.ext4",
        "e2fsck",
        "resize2fs",
        "debugfs",
        "git",
        "git-remote-https",
    ];
    assert_eq!(names(&older), expected);
    expected.insert(5, "dumpe2fs");
    assert_eq!(names(&current), expected);
}

#[cfg(target_os = "macos")]
#[test]
fn runtime_git_is_admitted_only_as_the_locked_file_in_the_runtime() {
    let directory = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(directory.path()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut program = Vec::new();
    for word in [0xfeed_facf_u32, 0x0100_000c, 0, 2] {
        program.extend_from_slice(&word.to_le_bytes());
    }
    program.extend_from_slice(b"synthetic git");
    for name in ["git", "git-remote-https"] {
        write_artifact(&root.join(name), &program, 0o500);
    }
    let lock = ArtifactLock::for_test(
        spec("git", &program),
        spec("kernel", b"kernel"),
        spec("initramfs", b"initramfs"),
    );
    assert_eq!(
        lock.admit_runtime_git(&root).unwrap(),
        (root.join("git"), root.clone())
    );

    // A git swapped in place, with the same name and mode, is refused.
    std::fs::remove_file(root.join("git")).unwrap();
    let mut swapped = program.clone();
    swapped.push(b'!');
    write_artifact(&root.join("git"), &swapped, 0o500);
    assert!(lock.admit_runtime_git(&root).is_err());
    assert!(lock.admit_runtime_git(&root.join("elsewhere")).is_err());
}

#[test]
fn parameter_paths_reject_argument_injection_characters() {
    for path in ["a,b", "a=b", "a\nb", "a\rb"] {
        assert!(matches!(
            validate_parameter_path(Path::new(path)),
            Err(ArtifactError::UnsafePath(_))
        ));
    }
    assert!(validate_parameter_path(Path::new("safe/path.img")).is_ok());
}

#[test]
fn immutable_admission_rejects_wrong_digest_and_size() {
    let staging = tempfile::tempdir().unwrap();
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(staging.path()).unwrap();
    let bytes = b"immutable artifact";
    let path = staging.path().join("artifact");
    write_artifact(&path, bytes, 0o400);

    let mut wrong_digest = spec("artifact", bytes);
    wrong_digest.sha256 = "0".repeat(64);
    assert!(matches!(
        admit_one(&root, &wrong_digest, false),
        Err(ArtifactError::DigestMismatch(rejected)) if rejected == path
    ));

    let mut wrong_size = spec("artifact", bytes);
    wrong_size.size += 1;
    assert!(matches!(
        admit_one(&root, &wrong_size, false),
        Err(ArtifactError::ConfinedPath(PathError::UnsafeFile(rejected))) if rejected == path
    ));
}

#[test]
fn immutable_format_checks_reject_wrong_architecture_elf_and_kernel() {
    let staging = tempfile::tempdir().unwrap();
    let host = ArtifactArchitecture::host().unwrap();
    let wrong_architecture = match host {
        ArtifactArchitecture::X86_64 => ArtifactArchitecture::Aarch64,
        ArtifactArchitecture::Aarch64 => ArtifactArchitecture::X86_64,
    };

    #[cfg(target_os = "linux")]
    {
        let elf_path = staging.path().join("wrong-architecture.elf");
        let mut elf = vec![0_u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
        elf[18..20].copy_from_slice(&wrong_architecture.elf_machine().to_le_bytes());
        write_artifact(&elf_path, &elf, 0o400);
        let mut elf_file = File::open(&elf_path).unwrap();
        assert!(matches!(
            validate_elf(&mut elf_file, &elf_path, host),
            Err(ArtifactError::InvalidElf(rejected)) if rejected == elf_path
        ));
    }

    let kernel_path = staging.path().join("wrong-architecture.kernel");
    let mut kernel = vec![0_u8; 0x240];
    match wrong_architecture {
        ArtifactArchitecture::X86_64 => {
            kernel[510..512].copy_from_slice(&[0x55, 0xaa]);
            kernel[0x202..0x206].copy_from_slice(b"HdrS");
        }
        ArtifactArchitecture::Aarch64 => {
            kernel[0x38..0x3c].copy_from_slice(b"ARM\x64");
        }
    }
    write_artifact(&kernel_path, &kernel, 0o400);
    let mut kernel_file = File::open(&kernel_path).unwrap();
    assert!(matches!(
        validate_kernel(&mut kernel_file, &kernel_path, host),
        Err(ArtifactError::InvalidKernel(rejected)) if rejected == kernel_path
    ));
}

#[test]
fn noncanonical_archive_is_rejected_even_if_it_contains_init() {
    let mut probe = vec![0_u8; 64];
    probe[..4].copy_from_slice(b"\x7fELF");
    probe[4] = 2;
    probe[5] = 1;
    probe[16..18].copy_from_slice(&2_u16.to_le_bytes());
    probe[18..20].copy_from_slice(
        &ArtifactArchitecture::host()
            .unwrap()
            .elf_machine()
            .to_le_bytes(),
    );
    let canonical = canonical_newc(&probe).unwrap();
    assert_eq!(find_newc_init(&canonical), Some(probe.as_slice()));
    let mut changed = canonical;
    changed.push(0);
    assert_ne!(
        canonical_newc(find_newc_init(&changed).unwrap()).unwrap(),
        changed
    );
}

#[test]
fn current_guest_capability_is_read_from_the_exact_pinned_init_and_never_guessed() {
    let task = tempfile::tempdir().unwrap();
    std::fs::set_permissions(task.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(task.path()).unwrap();
    let marker = codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER;
    for (index, capability) in [
        Vec::new(),
        marker.to_vec(),
        [marker, marker].concat(),
        b"\0CWGUESTABI\0seed=8;cw_catalog=0\0".to_vec(),
        [marker, b"\0CWGUESTABI\0seed=10;cw_catalog=2\0"].concat(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut init = vec![0; 64];
        init[..4].copy_from_slice(b"\x7fELF");
        init.extend(capability);
        let archive = canonical_newc(&init).unwrap();
        let name = format!("boot-{index}");
        write_artifact(&root.path().join(&name), &archive, 0o400);
        let admitted = admit_one(&root, &spec(&name, &archive), false).unwrap();
        let artifacts = AdmittedArtifacts::for_test(
            AdmittedArtifact::for_test("/unused/ch"),
            AdmittedArtifact::for_test("/unused/kernel"),
            admitted,
        );
        assert_eq!(
            artifacts.require_current_guest_seed_abi().is_ok(),
            index == 1
        );
        // What the marker declares, for naming the runtime to a person;
        // an init with no marker, or two, declares nothing.
        let current = std::str::from_utf8(&marker[12..marker.len() - 1]).unwrap();
        let declared = match index {
            1 => Some(current),
            3 => Some("seed=8;cw_catalog=0"),
            _ => None,
        };
        assert_eq!(
            artifacts.guest_runtime_abi().ok().as_deref(),
            declared,
            "{index}"
        );
        if index == 1 {
            let mut changed = archive;
            *changed.last_mut().unwrap() ^= 1;
            std::fs::set_permissions(
                root.path().join(&name),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            write_artifact(&root.path().join(&name), &changed, 0o400);
            assert!(matches!(
                artifacts.require_current_guest_seed_abi(),
                Err(ArtifactError::IdentityChanged(_))
            ));
        }
    }
}

#[test]
fn vm_only_capability_requires_exactly_one_marker() {
    let task = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = PrivateRoot::open(task.path()).unwrap();
    let marker = codewire_vmm_guest_probe::VM_ONLY_CAPABILITY_MARKER;
    for (index, capability) in [
        Vec::new(),
        marker.to_vec(),
        [marker, marker].concat(),
        b"CODEWIRE_GUEST_VM_ONLY_V1\0".to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut init = vec![0; 64];
        init[..4].copy_from_slice(b"\x7fELF");
        init.extend(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
        init.extend(capability);
        let archive = canonical_newc(&init).unwrap();
        let name = format!("vm-only-{index}");
        write_artifact(&root.path().join(&name), &archive, 0o400);
        let artifacts = AdmittedArtifacts::for_test(
            AdmittedArtifact::for_test("/unused/ch"),
            AdmittedArtifact::for_test("/unused/kernel"),
            admit_one(&root, &spec(&name, &archive), false).unwrap(),
        );
        artifacts.require_current_guest_seed_abi().unwrap();
        if index == 1 {
            artifacts.require_vm_only_guest().unwrap();
        } else {
            assert!(matches!(
                artifacts.require_vm_only_guest(),
                Err(ArtifactError::GuestVmOnlyUnsupported(_))
            ));
        }
    }
}

#[test]
fn workspace_root_share_capability_requires_exactly_one_marker() {
    let task = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = PrivateRoot::open(task.path()).unwrap();
    let marker = codewire_vmm_guest_probe::WORKSPACE_ROOT_SHARE_CAPABILITY_MARKER;
    for (index, capability) in [Vec::new(), marker.to_vec(), [marker, marker].concat()]
        .into_iter()
        .enumerate()
    {
        let mut init = vec![0; 64];
        init[..4].copy_from_slice(b"\x7fELF");
        init.extend(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
        init.extend(capability);
        let archive = canonical_newc(&init).unwrap();
        let name = format!("workspace-root-{index}");
        write_artifact(&root.path().join(&name), &archive, 0o400);
        let artifacts = AdmittedArtifacts::for_test(
            AdmittedArtifact::for_test("/unused/ch"),
            AdmittedArtifact::for_test("/unused/kernel"),
            admit_one(&root, &spec(&name, &archive), false).unwrap(),
        );
        if index == 1 {
            artifacts.require_workspace_root_share_guest().unwrap();
        } else {
            assert!(matches!(
                artifacts.require_workspace_root_share_guest(),
                Err(ArtifactError::GuestWorkspaceRootShareUnsupported(_))
            ));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn inline_state_disk_resize_capability_requires_exactly_one_initramfs_marker() {
    let task = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = PrivateRoot::open(task.path()).unwrap();
    let marker = codewire_vmm_guest_probe::INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER;
    for (index, capability) in [Vec::new(), marker.to_vec(), [marker, marker].concat()]
        .into_iter()
        .enumerate()
    {
        let mut init = vec![0; 64];
        init[..4].copy_from_slice(b"\x7fELF");
        init.extend(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
        init.extend(capability);
        let archive = canonical_newc(&init).unwrap();
        let name = format!("inline-resize-{index}");
        write_artifact(&root.path().join(&name), &archive, 0o400);
        let admitted = admit_one(&root, &spec(&name, &archive), false).unwrap();
        let supported = initramfs_supports_inline_state_disk_resize(&admitted).unwrap();
        assert_eq!(supported, index == 1, "case {index}");
    }
}

#[test]
fn live_runtime_capability_requires_the_exact_pinned_init() {
    let task = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = PrivateRoot::open(task.path()).unwrap();
    let marker = codewire_vmm_guest_probe::cw_runtime_live::LIVE_RUNTIME_CAPABILITY_MARKER;
    for (index, capability) in [
        Vec::new(),
        marker.to_vec(),
        [marker, marker].concat(),
        b"CODEWIRE_NATIVE_CW_LIVE_PUBLISHER_V0\0".to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut init = vec![0; 64];
        init[..4].copy_from_slice(b"\x7fELF");
        init.extend(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
        init.extend(capability);
        let archive = canonical_newc(&init).unwrap();
        let name = format!("publisher-{index}");
        write_artifact(&root.path().join(&name), &archive, 0o400);
        let artifacts = AdmittedArtifacts::for_test(
            AdmittedArtifact::for_test("/unused/ch"),
            AdmittedArtifact::for_test("/unused/kernel"),
            admit_one(&root, &spec(&name, &archive), false).unwrap(),
        );
        // Seed9/disk support alone must never imply a trusted publisher.
        artifacts.require_current_guest_seed_abi().unwrap();
        assert_eq!(
            artifacts.require_live_cw_runtime_publisher().is_ok(),
            index == 1
        );
        if index == 1 {
            let mut changed = archive;
            *changed.last_mut().unwrap() ^= 1;
            std::fs::set_permissions(
                root.path().join(&name),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            write_artifact(&root.path().join(&name), &changed, 0o400);
            assert!(matches!(
                artifacts.require_live_cw_runtime_publisher(),
                Err(ArtifactError::IdentityChanged(_))
            ));
        }
    }
}

#[test]
fn probe_only_archive_is_not_admitted_as_a_product_guest_root() {
    let architecture = ArtifactArchitecture::host().unwrap();
    let mut init = vec![0_u8; 64];
    init[..4].copy_from_slice(b"\x7fELF");
    init[4] = 2;
    init[5] = 1;
    init[16..18].copy_from_slice(&2_u16.to_le_bytes());
    init[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let staging = tempfile::tempdir().unwrap();
    let path = staging.path().join("probe-only.cpio");
    std::fs::write(&path, canonical_newc(&init).unwrap()).unwrap();

    assert!(matches!(
        validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture),
        Err(ArtifactError::InvalidInitramfs(rejected)) if rejected == path
    ));
}

#[test]
fn canonical_product_guest_root_requires_static_busybox_and_runc() {
    let architecture = ArtifactArchitecture::host().unwrap();
    let mut init = vec![0_u8; 64];
    init[..4].copy_from_slice(b"\x7fELF");
    init[4] = 2;
    init[5] = 1;
    init[16..18].copy_from_slice(&2_u16.to_le_bytes());
    init[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let busybox = init.clone();
    let runc = init.clone();
    let archive = canonical_guest_root_newc(&init, &busybox, &runc).unwrap();
    let staging = tempfile::tempdir().unwrap();
    let path = staging.path().join("product.cpio");
    std::fs::write(&path, &archive).unwrap();
    validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture).unwrap();

    let mut dynamic_busybox = busybox.clone();
    dynamic_busybox[32..40].copy_from_slice(&64_u64.to_le_bytes());
    dynamic_busybox[54..56].copy_from_slice(&56_u16.to_le_bytes());
    dynamic_busybox[56..58].copy_from_slice(&1_u16.to_le_bytes());
    dynamic_busybox.resize(120, 0);
    dynamic_busybox[64..68].copy_from_slice(&3_u32.to_le_bytes());
    let dynamic_archive = canonical_guest_root_newc(&init, &dynamic_busybox, &runc).unwrap();
    std::fs::write(&path, dynamic_archive).unwrap();
    assert!(matches!(
        validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture),
        Err(ArtifactError::InvalidInitramfs(rejected)) if rejected == path
    ));

    let mut dynamic_runc = runc;
    dynamic_runc[32..40].copy_from_slice(&64_u64.to_le_bytes());
    dynamic_runc[54..56].copy_from_slice(&56_u16.to_le_bytes());
    dynamic_runc[56..58].copy_from_slice(&1_u16.to_le_bytes());
    dynamic_runc.resize(120, 0);
    dynamic_runc[64..68].copy_from_slice(&3_u32.to_le_bytes());
    let dynamic_archive = canonical_guest_root_newc(&init, &busybox, &dynamic_runc).unwrap();
    std::fs::write(&path, dynamic_archive).unwrap();
    assert!(matches!(
        validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture),
        Err(ArtifactError::InvalidInitramfs(rejected)) if rejected == path
    ));
}

// Only an x86_64 guest root may embed a cw, and only an x86_64 host
// admits an x86_64 cw payload.
#[cfg(target_arch = "x86_64")]
#[test]
fn cw_image_boot_bundle_refuses_payload_provenance_and_mode_tampering() {
    use codewire_vmm_guest_probe::cw_runtime::{CwImageDescriptor, CwImagePayload};
    let mut cw = vec![0_u8; 136];
    cw[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    cw[16..18].copy_from_slice(&2_u16.to_le_bytes());
    cw[18..20].copy_from_slice(&62_u16.to_le_bytes());
    cw[32..40].copy_from_slice(&64_u64.to_le_bytes());
    cw[54..56].copy_from_slice(&56_u16.to_le_bytes());
    cw[56..58].copy_from_slice(&1_u16.to_le_bytes());
    cw[64..68].copy_from_slice(&1_u32.to_le_bytes());
    let descriptor = CwImageDescriptor {
        sha256: "c".repeat(64),
        size: 10240,
    };
    let identity = CwRuntimeProvenance {
        schema_version: 1,
        image_index_sha256: "d".repeat(64),
        image_manifest: descriptor.clone(),
        image_config: descriptor.clone(),
        image_layer: descriptor,
        layer_diff_id: "c".repeat(64),
        payload: CwImagePayload {
            schema_version: 2,
            protocol_version: 1,
            record_version: 1,
            package_version: "0.1.0".to_owned(),
            target: "x86_64-unknown-linux-musl".into(),
            source_revision: "a".repeat(40),
            source_tree_sha256: "b".repeat(64),
            rustc: "rustc 1.93.0 (fixture)".into(),
            sha256: format!("{:x}", Sha256::digest(&cw)),
            size: cw.len() as u64,
        },
    };
    let provenance = serde_json::to_vec(&identity).unwrap();
    let archive =
        canonical_guest_root_newc_with_cw(&cw, &cw, &cw, Some((&cw, &provenance))).unwrap();
    let task = tempfile::tempdir().unwrap();
    let path = task.path().join("cw-boot.cpio");
    std::fs::write(&path, &archive).unwrap();
    validate_initramfs(
        &mut File::open(&path).unwrap(),
        &path,
        ArtifactArchitecture::X86_64,
    )
    .unwrap();
    assert!(
        validate_initramfs(
            &mut File::open(&path).unwrap(),
            &path,
            ArtifactArchitecture::Aarch64
        )
        .is_err()
    );
    let selected = find_newc_entry(&archive, identity.archive_entry().as_bytes()).unwrap();
    let start = selected.as_ptr() as usize - archive.as_ptr() as usize;
    let mut changed = archive.clone();
    changed[start + 135] = 1;
    std::fs::write(&path, &changed).unwrap();
    assert!(
        validate_initramfs(
            &mut File::open(&path).unwrap(),
            &path,
            ArtifactArchitecture::X86_64
        )
        .is_err()
    );
    let entry_name = identity.archive_entry();
    let name_offset = archive
        .windows(entry_name.len())
        .position(|window| window == entry_name.as_bytes())
        .unwrap();
    changed = archive.clone();
    // newc c_mode starts 14 bytes into the 110-byte header.
    changed[name_offset - 110 + 14..name_offset - 110 + 22].copy_from_slice(b"000081ff");
    std::fs::write(&path, &changed).unwrap();
    assert!(
        validate_initramfs(
            &mut File::open(&path).unwrap(),
            &path,
            ArtifactArchitecture::X86_64
        )
        .is_err()
    );
    changed = archive;
    changed.push(0);
    std::fs::write(&path, &changed).unwrap();
    assert!(
        validate_initramfs(
            &mut File::open(&path).unwrap(),
            &path,
            ArtifactArchitecture::X86_64
        )
        .is_err()
    );
    let mut changed_identity = identity;
    changed_identity.payload.protocol_version = 2;
    assert!(
        canonical_guest_root_newc_with_cw(
            &cw,
            &cw,
            &cw,
            Some((&cw, &serde_json::to_vec(&changed_identity).unwrap()))
        )
        .is_err()
    );
}

#[test]
fn canonical_product_guest_root_requires_exact_bootstrap_null_device() {
    let architecture = ArtifactArchitecture::host().unwrap();
    let mut executable = vec![0_u8; 64];
    executable[..4].copy_from_slice(b"\x7fELF");
    executable[4] = 2;
    executable[5] = 1;
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    executable[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let archive = canonical_guest_root_newc(&executable, &executable, &executable).unwrap();
    let staging = tempfile::tempdir().unwrap();
    let path = staging.path().join("product.cpio");
    std::fs::write(&path, &archive).unwrap();
    validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture).unwrap();

    let null_name = archive
        .windows(9)
        .position(|bytes| bytes == b"dev/null\0")
        .unwrap();
    let null_header = null_name - 110;
    for (relative, replacement) in [
        (14, b"000081b6"), // regular file instead of character device
        (14, b"000021ff"), // excessive permissions
        (22, b"00000001"), // non-root owner
        (78, b"00000005"), // console major
        (86, b"00000005"), // /dev/zero instead of /dev/null
    ] {
        let mut changed = archive.clone();
        changed[null_header + relative..null_header + relative + 8].copy_from_slice(replacement);
        std::fs::write(&path, changed).unwrap();
        assert!(matches!(
            validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture),
            Err(ArtifactError::InvalidInitramfs(_))
        ));
    }

    // Reconstruct the prior layout: no bootstrap dev entries and inode
    // numbering starts at one. Old archives require a rebuild; admission
    // must not silently continue accepting the broken startup contract.
    let product_start = (null_name + 9).next_multiple_of(4);
    let mut prior = archive[product_start..].to_vec();
    let mut offset = 0;
    loop {
        let name_size = parse_hex_u32(&prior[offset + 94..offset + 102]).unwrap() as usize;
        let size = parse_hex_u32(&prior[offset + 54..offset + 62]).unwrap() as usize;
        let name_end = offset + 110 + name_size;
        let next = (name_end.next_multiple_of(4) + size).next_multiple_of(4);
        if &prior[offset + 110..name_end] == b"TRAILER!!!\0" {
            prior.truncate(next);
            prior.resize(next.next_multiple_of(512), 0);
            break;
        }
        let inode = parse_hex_u32(&prior[offset + 6..offset + 14]).unwrap() - 2;
        prior[offset + 6..offset + 14].copy_from_slice(format!("{inode:08x}").as_bytes());
        offset = next;
    }
    std::fs::write(&path, prior).unwrap();
    assert!(matches!(
        validate_initramfs(&mut File::open(&path).unwrap(), &path, architecture),
        Err(ArtifactError::InvalidInitramfs(_))
    ));
}

#[test]
fn admitted_product_busybox_is_reopened_and_digest_bound() {
    let architecture = ArtifactArchitecture::host().unwrap();
    let mut executable = vec![0_u8; 64];
    executable[..4].copy_from_slice(b"\x7fELF");
    executable[4] = 2;
    executable[5] = 1;
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    executable[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let archive = canonical_guest_root_newc(&executable, &executable, &executable).unwrap();
    let staging = tempfile::tempdir().unwrap();
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = staging.path().join("initramfs");
    write_artifact(&path, &archive, 0o400);
    let root = PrivateRoot::open(staging.path()).unwrap();
    let admitted = admit_one(&root, &spec("initramfs", &archive), false).unwrap();

    assert_eq!(
        read_canonical_initramfs_entry(&admitted, b"bin/busybox").unwrap(),
        executable
    );
    assert!(matches!(
        read_canonical_initramfs_entry(&admitted, b"missing"),
        Err(ArtifactError::InvalidInitramfs(rejected)) if rejected == path
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn igvm_header_validation_accepts_v1_and_v2_and_rejects_malformed_images() {
    let build_igvm = |version: u32, var_offset: u32, var_size: u32, total_size: u32, len: usize| {
        let mut bytes = vec![0_u8; len];
        bytes[0..4].copy_from_slice(b"IGVM");
        bytes[4..8].copy_from_slice(&version.to_le_bytes());
        bytes[8..12].copy_from_slice(&var_offset.to_le_bytes());
        bytes[12..16].copy_from_slice(&var_size.to_le_bytes());
        bytes[16..20].copy_from_slice(&total_size.to_le_bytes());
        bytes
    };

    let dir = tempfile::tempdir().unwrap();
    let v1_path = dir.path().join("stage0-v1.igvm");
    std::fs::write(&v1_path, build_igvm(1, 24, 16, 64, 64)).unwrap();
    igvm::validate_igvm(&mut File::open(&v1_path).unwrap(), &v1_path).unwrap();

    let v2_path = dir.path().join("stage0-v2.igvm");
    std::fs::write(&v2_path, build_igvm(2, 32, 16, 64, 64)).unwrap();
    igvm::validate_igvm(&mut File::open(&v2_path).unwrap(), &v2_path).unwrap();

    for (name, bytes) in [
        ("bad-magic", vec![0_u8; 64]),
        ("too-short", b"IGVM".to_vec()),
        ("unsupported-version", build_igvm(3, 32, 16, 64, 64)),
        ("v2-offset-too-small", build_igvm(2, 24, 16, 64, 64)),
        ("unaligned-offset", build_igvm(1, 28, 16, 64, 64)),
        ("size-mismatch", build_igvm(1, 24, 16, 64, 48)),
        ("var-overflows-total", build_igvm(1, 24, 48, 64, 64)),
    ] {
        let bad = dir.path().join(name);
        std::fs::write(&bad, bytes).unwrap();
        assert!(
            matches!(
                igvm::validate_igvm(&mut File::open(&bad).unwrap(), &bad),
                Err(ArtifactError::InvalidIgvm(_))
            ),
            "expected InvalidIgvm for {name}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn lock_accepts_optional_igvm_and_rejects_explicit_null() {
    let vmm = spec("cloud-hypervisor", b"vmm");
    let kernel = spec("kernel", b"kernel");
    let initramfs = spec("initramfs", b"initramfs");
    let mut lock = ArtifactLock::for_test(vmm, kernel, initramfs);
    let without_igvm = serde_json::to_value(&lock).unwrap();
    assert!(without_igvm.get("igvm").is_none());

    lock.igvm = Some(spec("stage0.igvm", b"IGVM"));
    let encoded = serde_json::to_vec(&lock).unwrap();
    let decoded: ArtifactLock = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, lock);
    assert_eq!(decoded.data_files().len(), 3);

    let mut null_igvm = without_igvm;
    null_igvm
        .as_object_mut()
        .unwrap()
        .insert("igvm".to_owned(), serde_json::Value::Null);
    assert!(serde_json::from_value::<ArtifactLock>(null_igvm).is_err());
}

#[test]
fn revalidate_fast_path_accepts_unchanged_and_rejects_inplace_modification() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("artifacts");
    std::fs::create_dir(&root_path).unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(&root_path).unwrap();

    let original = b"codewire-artifact-payload-v1";
    let artifact = AdmittedArtifact::admit_test_file(&root, "kernel", original);

    // Unchanged file succeeds via metadata fast path.
    artifact.revalidate().unwrap();

    // Same-inode, same-size in-place byte modification updates ctime, forcing
    // a SHA-256 check and rejecting the tampered artifact.
    let path = root_path.join("kernel");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all(b"CODEWIRE-ARTIFACT-PAYLOAD-V2").unwrap();
    file.sync_all().unwrap();
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

    assert!(matches!(
        artifact.revalidate(),
        Err(ArtifactError::IdentityChanged(_))
    ));
}

#[test]
fn cached_guest_seed_abi_accepts_unchanged_and_rejects_inplace_modification() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("artifacts");
    std::fs::create_dir(&root_path).unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(&root_path).unwrap();

    let architecture = ArtifactArchitecture::host().unwrap();
    let mut executable = vec![0_u8; 64];
    executable[..4].copy_from_slice(b"\x7fELF");
    executable[4] = 2;
    executable[5] = 1;
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    executable[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let mut init = executable.clone();
    init.extend_from_slice(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
    let archive = canonical_guest_root_newc(&init, &executable, &executable).unwrap();

    let mut initramfs = AdmittedArtifact::admit_test_file(&root, "initramfs", &archive);
    let verified = with_opened(&root, &initramfs, |file| {
        validate_initramfs(
            file,
            initramfs.path(),
            ArtifactArchitecture::host().unwrap(),
        )
    })
    .unwrap();
    assert!(verified);
    initramfs.guest_seed_abi_verified = verified;

    let artifacts = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/vmm"),
        AdmittedArtifact::for_test("/unused/kernel"),
        initramfs,
    );

    // Unchanged initramfs succeeds via the cached ABI + revalidate fast path.
    artifacts.require_current_guest_seed_abi().unwrap();

    // Same-inode, same-size in-place modification updates ctime, forcing
    // revalidate() to SHA-256 check and reject the tampered initramfs.
    let path = root_path.join("initramfs");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut tampered = archive.clone();
    tampered[0] ^= 0xff;
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all(&tampered).unwrap();
    file.sync_all().unwrap();
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

    assert!(matches!(
        artifacts.require_current_guest_seed_abi(),
        Err(ArtifactError::IdentityChanged(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn admitted_artifacts_serde_and_matches_lock_reject_tampered_spec() {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("artifacts");
    std::fs::create_dir(&root_path).unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(&root_path).unwrap();

    let vmm_bytes = b"vmm-bytes";
    let kernel_bytes = b"kernel-bytes";
    let initramfs_bytes = b"initramfs-bytes";
    write_artifact(&root_path.join("cloud-hypervisor"), vmm_bytes, 0o500);
    write_artifact(&root_path.join("kernel"), kernel_bytes, 0o400);
    write_artifact(&root_path.join("initramfs"), initramfs_bytes, 0o400);

    let lock = ArtifactLock::for_test(
        spec("cloud-hypervisor", vmm_bytes),
        spec("kernel", kernel_bytes),
        spec("initramfs", initramfs_bytes),
    );
    let vmm = admit_one(&root, &lock.cloud_hypervisor.artifact, true).unwrap();
    let kernel = admit_one(&root, &lock.kernel, false).unwrap();
    let initramfs = admit_one(&root, &lock.initramfs, false).unwrap();
    let admitted = AdmittedArtifacts::for_test(vmm, kernel, initramfs);

    // Round-trip through JSON (as passed over the parent->supervisor pipe)
    // and verify matches_lock + revalidate succeed.
    let encoded = serde_json::to_vec(&admitted).unwrap();
    let decoded: AdmittedArtifacts = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, admitted);
    assert!(decoded.matches_lock(&root_path, &lock));
    decoded.revalidate().unwrap();

    // Tampered lock SHA-256 or different root is rejected.
    let mut wrong_lock = lock.clone();
    wrong_lock.kernel.sha256 = "0".repeat(64);
    assert!(!decoded.matches_lock(&root_path, &wrong_lock));
    assert!(!decoded.matches_lock(Path::new("/other/artifacts"), &lock));
}

#[cfg(target_os = "linux")]
#[test]
fn retained_metadata_accepts_historical_ch_release_while_strict_rejects_it() {
    let mut v54_lock = ArtifactLock::for_test(
        spec("cloud-hypervisor", b"v54-vmm"),
        spec("kernel", b"kernel"),
        spec("initramfs", b"initramfs"),
    );
    v54_lock.cloud_hypervisor.version = "v54.0".to_owned();

    // Retained manifests on disk may pin an earlier Cloud Hypervisor release,
    // while strict admission for new runtime sources still requires the
    // current pinned release.
    v54_lock.validate_retained_metadata().unwrap();
    assert!(matches!(
        v54_lock.validate_metadata(),
        Err(ArtifactError::WrongCloudHypervisorRelease { expected })
            if expected == CLOUD_HYPERVISOR_RELEASE
    ));

    for accepted in [
        b"cloud-hypervisor v54.0".as_slice(),
        b"cloud-hypervisor v54.0\n".as_slice(),
        b"cloud-hypervisor v54.0.0".as_slice(),
        b"cloud-hypervisor v54.0.0\n".as_slice(),
    ] {
        assert!(expected_cloud_hypervisor_version_output_for(
            accepted, "v54.0"
        ));
    }
    for rejected in [
        b"cloud-hypervisor v55.0\n".as_slice(),
        b"cloud-hypervisor v54.1\n".as_slice(),
        b"cloud-hypervisor v54.0\nextra\n".as_slice(),
    ] {
        assert!(!expected_cloud_hypervisor_version_output_for(
            rejected, "v54.0"
        ));
    }

    for malformed in ["", "54.0", "v54", "v54.0\n", "v54.0.0.0", "not-a-version"] {
        let mut bad = v54_lock.clone();
        bad.cloud_hypervisor.version = malformed.to_owned();
        assert!(
            matches!(
                bad.validate_retained_metadata(),
                Err(ArtifactError::WrongCloudHypervisorRelease { expected })
                    if expected == CLOUD_HYPERVISOR_RELEASE
            ),
            "expected malformed retained CH version {malformed:?} to be rejected"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn require_guest_checkpoint_abi_fast_path_persists_across_serde_and_rejects_tampered_initramfs() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("artifacts");
    std::fs::create_dir(&root_path).unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(&root_path).unwrap();

    let architecture = ArtifactArchitecture::host().unwrap();
    let mut executable = vec![0_u8; 64];
    executable[..4].copy_from_slice(b"\x7fELF");
    executable[4] = 2;
    executable[5] = 1;
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    executable[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());
    let mut init = executable.clone();
    init.extend_from_slice(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
    init.extend_from_slice(codewire_vmm_guest_probe::GUEST_CHECKPOINT_ABI_MARKER);
    let archive = canonical_guest_root_newc(&init, &executable, &executable).unwrap();

    let initramfs_path = root_path.join("initramfs");
    write_artifact(&initramfs_path, &archive, 0o400);
    let initramfs_spec = spec("initramfs", &archive);
    let initramfs = admit_initramfs(&root, &initramfs_spec, architecture).unwrap();
    assert!(initramfs.guest_seed_abi_verified);
    assert!(initramfs.guest_checkpoint_abi_verified);

    // Round-trip through JSON to simulate parent->supervisor child handoff
    // where the process-local initramfs capability cache starts empty.
    let artifacts = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/vmm"),
        AdmittedArtifact::for_test("/unused/kernel"),
        initramfs,
    );
    let encoded = serde_json::to_vec(&artifacts).unwrap();
    let decoded: AdmittedArtifacts = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded.initramfs.guest_checkpoint_abi_verified);

    // Evict this artifact from the process-local cache so any fallback to
    // `cached_initramfs_capabilities` (full initramfs read + SHA-256 + CPIO
    // parse) would re-insert its key.
    let cache_key = initramfs_caps_key(&decoded.initramfs);
    initramfs_caps_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&cache_key);

    decoded.require_guest_checkpoint_abi().unwrap();
    assert!(
        !initramfs_caps_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&cache_key),
        "expected require_guest_checkpoint_abi to take the persisted fast path without re-reading initramfs"
    );

    // Same-inode, same-size in-place tampering updates ctime, forcing
    // `revalidate()` to SHA-256 check and reject the modified initramfs.
    std::fs::set_permissions(&initramfs_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut tampered = archive.clone();
    tampered[0] ^= 0xff;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&initramfs_path)
        .unwrap();
    file.write_all(&tampered).unwrap();
    file.sync_all().unwrap();
    drop(file);
    std::fs::set_permissions(&initramfs_path, std::fs::Permissions::from_mode(0o400)).unwrap();

    assert!(matches!(
        decoded.require_guest_checkpoint_abi(),
        Err(ArtifactError::IdentityChanged(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn require_guest_checkpoint_abi_rejects_missing_marker_and_defaults_false_for_legacy_json() {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("artifacts");
    std::fs::create_dir(&root_path).unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = PrivateRoot::open(&root_path).unwrap();

    let architecture = ArtifactArchitecture::host().unwrap();
    let mut executable = vec![0_u8; 64];
    executable[..4].copy_from_slice(b"\x7fELF");
    executable[4] = 2;
    executable[5] = 1;
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    executable[18..20].copy_from_slice(&architecture.elf_machine().to_le_bytes());

    // Initramfs without GUEST_CHECKPOINT_ABI_MARKER must set flag=false and be rejected.
    let mut init_no_ckpt = executable.clone();
    init_no_ckpt.extend_from_slice(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
    let archive_no_ckpt =
        canonical_guest_root_newc(&init_no_ckpt, &executable, &executable).unwrap();
    write_artifact(&root_path.join("initramfs-nockpt"), &archive_no_ckpt, 0o400);
    let initramfs_no_ckpt = admit_initramfs(
        &root,
        &spec("initramfs-nockpt", &archive_no_ckpt),
        architecture,
    )
    .unwrap();
    assert!(!initramfs_no_ckpt.guest_checkpoint_abi_verified);
    let artifacts_no_ckpt = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/vmm"),
        AdmittedArtifact::for_test("/unused/kernel"),
        initramfs_no_ckpt,
    );
    assert!(matches!(
        artifacts_no_ckpt.require_guest_checkpoint_abi(),
        Err(ArtifactError::GuestCheckpointUnsupported(_))
    ));

    // Legacy JSON without `guest_checkpoint_abi_verified` deserializes with
    // `false` and safely falls back to inspecting the initramfs.
    let mut init_with_ckpt = executable.clone();
    init_with_ckpt.extend_from_slice(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER);
    init_with_ckpt.extend_from_slice(codewire_vmm_guest_probe::GUEST_CHECKPOINT_ABI_MARKER);
    let archive_with_ckpt =
        canonical_guest_root_newc(&init_with_ckpt, &executable, &executable).unwrap();
    write_artifact(&root_path.join("initramfs-ckpt"), &archive_with_ckpt, 0o400);
    let initramfs_ckpt = admit_initramfs(
        &root,
        &spec("initramfs-ckpt", &archive_with_ckpt),
        architecture,
    )
    .unwrap();
    let mut value = serde_json::to_value(&initramfs_ckpt).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("guest_checkpoint_abi_verified");
    let legacy_decoded: AdmittedArtifact = serde_json::from_value(value).unwrap();
    assert!(!legacy_decoded.guest_checkpoint_abi_verified);
    let artifacts_legacy = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/vmm"),
        AdmittedArtifact::for_test("/unused/kernel"),
        legacy_decoded,
    );
    artifacts_legacy.require_guest_checkpoint_abi().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn wirevm_selection_fails_closed_when_absent_and_selects_when_present() {
    let mut artifacts = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/cloud-hypervisor"),
        AdmittedArtifact::for_test("/unused/kernel"),
        AdmittedArtifact::for_test("/unused/initramfs"),
    );
    assert!(matches!(
        artifacts.with_wirevm_selected(),
        Err(ArtifactError::MissingWirevmArtifact)
    ));

    artifacts.wirevm = Some(AdmittedArtifact::for_test("/unused/wirevm"));
    let selected = artifacts.with_wirevm_selected().unwrap();
    assert_eq!(
        selected.cloud_hypervisor.path(),
        Path::new("/unused/wirevm")
    );
    assert!(expected_wirevm_version_output_for(
        b"wirevm 0.1.0\n",
        "v0.1.0"
    ));
    assert!(expected_wirevm_version_output_for(
        b"wirevm v0.1.0\n",
        "v0.1.0"
    ));
    assert!(!expected_wirevm_version_output_for(
        b"wirevm 0.2.0\n",
        "v0.1.0"
    ));
    assert!(!expected_wirevm_version_output_for(
        b"cloud-hypervisor v55.0\n",
        "v0.1.0"
    ));
}
