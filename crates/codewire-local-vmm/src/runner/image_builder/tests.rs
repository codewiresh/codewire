use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;

use super::*;

fn short_temp_root() -> (tempfile::TempDir, PrivateRoot) {
    let dir = tempfile::Builder::new()
        .prefix("ib-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let canonical = fs::canonicalize(dir.path()).unwrap();
    let root = PrivateRoot::open(&canonical).unwrap();
    (dir, root)
}

fn state_root_for_candidate_socket_len(
    target_socket_len: usize,
) -> (tempfile::TempDir, PrivateRoot) {
    let (dir, base) = short_temp_root();
    let suffix_len = 1
        + WORK_DIRECTORY.len()
        + 1
        + Uuid::nil().simple().to_string().len()
        + 1
        + VSOCK_SOCKET_DIR.len()
        + 1
        + VSOCK_SOCKET_NAME.len();
    let target_root_len = target_socket_len
        .checked_sub(suffix_len)
        .expect("target socket length must exceed fixed build work suffix");
    let current_len = base.path().as_os_str().len();
    let extra = target_root_len
        .checked_sub(current_len + 1)
        .expect("short temp root must leave room for boundary padding");
    let padded = base
        .ensure_dir(Path::new(&"x".repeat(extra)), 0o700)
        .unwrap();
    let root = PrivateRoot::open(&padded).unwrap();
    assert_eq!(
        root.path().as_os_str().len() + suffix_len,
        target_socket_len
    );
    (dir, root)
}

fn bind_private_socket(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    set_socket_private(path).unwrap();
    drop(listener);
}

#[test]
fn short_state_root_places_sockets_in_work_root_without_touching_tmp() {
    let (_temp, state_root) = short_temp_root();
    let predicted_socket_dir = socket_dir::predicted(state_root.path());
    assert!(!predicted_socket_dir.exists());

    let created = BuildWork::create(&state_root).unwrap();
    let expected_work_root = state_root.path().join(WORK_DIRECTORY).join(&created.name);
    assert_eq!(created.root.path(), expected_work_root);
    assert_eq!(created.vsock_socket, vsock_socket_path(&expected_work_root));
    assert!(expected_work_root.join(VSOCK_SOCKET_DIR).is_dir());
    #[cfg(target_os = "linux")]
    {
        assert_eq!(created.api_socket, api_socket_path(&expected_work_root));
        assert!(expected_work_root.join(API_SOCKET_DIR).is_dir());
    }
    assert!(!predicted_socket_dir.exists());
    assert!(!state_root.path().join(socket_dir::RECORD).exists());

    let opened = BuildWork::open(&state_root, &created.name).unwrap();
    assert_eq!(opened.root.path(), created.root.path());
    assert_eq!(opened.vsock_socket, created.vsock_socket);
    #[cfg(target_os = "linux")]
    assert_eq!(opened.api_socket, created.api_socket);
    assert!(!predicted_socket_dir.exists());
    assert!(!state_root.path().join(socket_dir::RECORD).exists());

    bind_private_socket(&created.vsock_socket);
    #[cfg(target_os = "linux")]
    bind_private_socket(&created.api_socket);
    assert!(created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(created.api_socket.exists());

    // Dropping the builder's non-owning handle unlinks sockets without removing
    // the work directory owned by the supervisor.
    drop(opened);
    assert!(!created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(!created.api_socket.exists());
    assert!(expected_work_root.join(VSOCK_SOCKET_DIR).is_dir());
    #[cfg(target_os = "linux")]
    assert!(expected_work_root.join(API_SOCKET_DIR).is_dir());
    assert!(expected_work_root.is_dir());

    drop(created);
    assert!(!expected_work_root.exists());
    assert!(!predicted_socket_dir.exists());
}

#[test]
fn long_state_root_falls_back_to_socket_dir_and_cleans_up_on_drop() {
    let (_temp, state_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES + 24);

    let created = BuildWork::create(&state_root).unwrap();
    let expected_work_root = state_root.path().join(WORK_DIRECTORY).join(&created.name);
    let expected_socket_root = socket_dir::predicted(state_root.path())
        .join(SOCKET_PARENT_DIRECTORY)
        .join(&created.name);

    assert_eq!(created.root.path(), expected_work_root);
    assert!(expected_socket_root.is_dir());
    assert_eq!(
        created.vsock_socket,
        vsock_socket_path(&expected_socket_root)
    );
    assert!(expected_socket_root.join(VSOCK_SOCKET_DIR).is_dir());
    assert!(created.vsock_socket.as_os_str().len() <= socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(created.api_socket, api_socket_path(&expected_socket_root));
        assert!(expected_socket_root.join(API_SOCKET_DIR).is_dir());
        assert!(created.api_socket.as_os_str().len() <= socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    }
    assert!(!created.vsock_socket.starts_with(created.root.path()));

    let opened = BuildWork::open(&state_root, &created.name).unwrap();
    assert_eq!(opened.root.path(), created.root.path());
    assert_eq!(opened.vsock_socket, created.vsock_socket);
    #[cfg(target_os = "linux")]
    assert_eq!(opened.api_socket, created.api_socket);

    bind_private_socket(&created.vsock_socket);
    #[cfg(target_os = "linux")]
    bind_private_socket(&created.api_socket);

    drop(opened);
    assert!(!created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(!created.api_socket.exists());
    assert!(expected_socket_root.join(VSOCK_SOCKET_DIR).is_dir());
    #[cfg(target_os = "linux")]
    assert!(expected_socket_root.join(API_SOCKET_DIR).is_dir());
    assert!(expected_socket_root.is_dir());
    assert!(expected_work_root.is_dir());

    drop(created);
    assert!(!expected_socket_root.exists());
    assert!(!expected_work_root.exists());
}

#[test]
fn socket_placement_switches_at_exact_maximum_socket_path_bytes() {
    let (_at_limit_temp, at_limit_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    let predicted_at_limit = socket_dir::predicted(at_limit_root.path());
    let at_limit = BuildWork::create(&at_limit_root).unwrap();
    assert_eq!(
        at_limit.vsock_socket,
        vsock_socket_path(at_limit.root.path())
    );
    assert_eq!(
        at_limit.vsock_socket.as_os_str().len(),
        socket_dir::MAXIMUM_SOCKET_PATH_BYTES
    );
    assert!(!predicted_at_limit.exists());
    let opened_at_limit = BuildWork::open(&at_limit_root, &at_limit.name).unwrap();
    assert_eq!(opened_at_limit.vsock_socket, at_limit.vsock_socket);
    drop(opened_at_limit);
    drop(at_limit);

    let (_over_limit_temp, over_limit_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES + 1);
    let over_limit = BuildWork::create(&over_limit_root).unwrap();
    let expected_socket_root = socket_dir::predicted(over_limit_root.path())
        .join(SOCKET_PARENT_DIRECTORY)
        .join(&over_limit.name);
    assert_eq!(
        over_limit.vsock_socket,
        vsock_socket_path(&expected_socket_root)
    );
    let opened_over_limit = BuildWork::open(&over_limit_root, &over_limit.name).unwrap();
    assert_eq!(opened_over_limit.vsock_socket, over_limit.vsock_socket);
    drop(opened_over_limit);
    drop(over_limit);
    assert!(!expected_socket_root.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn build_work_sockets_pass_image_build_vm_config_validation() {
    use crate::artifact::{AdmittedArtifact, AdmittedArtifacts};

    let artifacts = AdmittedArtifacts {
        cloud_hypervisor: AdmittedArtifact::for_test("/opt/codewire/cloud-hypervisor"),
        virtiofsd: None,
        wirevm: None,
        kernel: AdmittedArtifact::for_test("/opt/codewire/vmlinux"),
        initramfs: AdmittedArtifact::for_test("/opt/codewire/initramfs.cpio"),
        igvm: None,
    };
    let assert_valid = |work: &BuildWork| {
        let config = ImageBuildVmConfig::new(
            &artifacts,
            work.seed.clone(),
            work.root.path().join(SETUP_NAME),
            work.root.path().join("staged.raw"),
            work.api_socket.clone(),
            work.vsock_socket.clone(),
            builder_cid(Uuid::new_v4()),
            BUILDER_VCPUS,
            BUILDER_MEMORY_MIB,
        );
        config.validate().unwrap();
        config.command().unwrap();
    };

    let (_short_temp, short_root) = short_temp_root();
    let short_created = BuildWork::create(&short_root).unwrap();
    assert_valid(&short_created);
    let short_opened = BuildWork::open(&short_root, &short_created.name).unwrap();
    assert_valid(&short_opened);
    drop(short_opened);
    drop(short_created);

    let (_long_temp, long_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES + 24);
    let long_created = BuildWork::create(&long_root).unwrap();
    assert!(
        !long_created
            .api_socket
            .starts_with(long_created.root.path())
    );
    assert_valid(&long_created);
    let long_opened = BuildWork::open(&long_root, &long_created.name).unwrap();
    assert_valid(&long_opened);
    drop(long_opened);
    drop(long_created);
}

fn minimal_initramfs_with_marker(marker: &[u8]) -> Vec<u8> {
    let mut init = vec![0; 64];
    init[..4].copy_from_slice(b"\x7fELF");
    init.extend_from_slice(marker);

    let mut archive = Vec::new();
    let push_entry = |out: &mut Vec<u8>, name: &[u8], mode: u32, body: &[u8]| {
        let namesize = name.len() + 1;
        let header = format!(
            "070701{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{filesize:08x}{devmajor:08x}{devminor:08x}{rdevmajor:08x}{rdevminor:08x}{namesize:08x}{check:08x}",
            ino = 1,
            mode = mode,
            uid = 0,
            gid = 0,
            nlink = 1,
            mtime = 0,
            filesize = body.len(),
            devmajor = 0,
            devminor = 0,
            rdevmajor = 0,
            rdevminor = 0,
            namesize = namesize,
            check = 0,
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name);
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(body);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    push_entry(&mut archive, b"init", 0o100_755, &init);
    push_entry(&mut archive, b"TRAILER!!!", 0, &[]);
    archive
}

#[tokio::test]
async fn image_build_vm_refuses_outdated_guest_seed_abi_before_opening_work() {
    use crate::artifact::{AdmittedArtifact, AdmittedArtifacts, ArtifactError};

    let (_temp, root) = short_temp_root();
    let outdated = AdmittedArtifact::admit_test_file(
        &root,
        "initramfs-outdated.cpio",
        &minimal_initramfs_with_marker(b"\0CWGUESTABI\0seed=16;cw_catalog=1;net=2\0"),
    );
    let outdated_artifacts = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/ch"),
        AdmittedArtifact::for_test("/unused/kernel"),
        outdated,
    );
    let error = run_image_build_vm(
        &outdated_artifacts,
        &root,
        "not-a-uuid",
        Path::new("/unused/staged.raw"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            ImageBuildError::Artifact(ArtifactError::GuestSeedProtocolUnsupported(_))
        ),
        "expected GuestSeedProtocolUnsupported, got {error:?}"
    );

    let current = AdmittedArtifact::admit_test_file(
        &root,
        "initramfs-current.cpio",
        &minimal_initramfs_with_marker(codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER),
    );
    let current_artifacts = AdmittedArtifacts::for_test(
        AdmittedArtifact::for_test("/unused/ch"),
        AdmittedArtifact::for_test("/unused/kernel"),
        current,
    );
    let error = run_image_build_vm(
        &current_artifacts,
        &root,
        "not-a-uuid",
        Path::new("/unused/staged.raw"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, ImageBuildError::InvalidWork),
        "expected current ABI to pass and reach InvalidWork, got {error:?}"
    );
}
