use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustls::pki_types::CertificateDer;

use super::linux::{
    bundle_or_none, is_mount_root, is_read_only, platform_mount, read_checked_roots_from,
};
use super::{MountMode, read_mounted_optional_roots_sync, read_optional_roots};
use crate::TlsError;

const BUNDLE: &str = "ca.crt";

fn ca_pem() -> String {
    let key = rcgen::KeyPair::generate().expect("generate test CA key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).expect("self-sign test CA").pem()
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("set test permissions");
}

/// A mount laid out as the kubelet lays out a ConfigMap volume:
/// `ca.crt -> ..data/ca.crt`, `..data -> ..<timestamp>`, the file 0444.
fn kubelet_mount() -> tempfile::TempDir {
    let mount = tempfile::tempdir().expect("create test mount dir");
    let versioned = mount.path().join("..2026_11_16_13_00_00.1");
    std::fs::create_dir(&versioned).expect("create versioned dir");
    std::fs::write(versioned.join(BUNDLE), ca_pem()).expect("write test CA bundle");
    chmod(&versioned.join(BUNDLE), 0o444);
    chmod(&versioned, 0o755);
    symlink("..2026_11_16_13_00_00.1", mount.path().join("..data")).expect("create ..data symlink");
    symlink("..data/ca.crt", mount.path().join(BUNDLE)).expect("create ca.crt symlink");
    chmod(mount.path(), 0o755);
    mount
}

/// Read `mount` as the platform's own mount: the tests below lay one out in
/// a plain directory, which the real check refuses.
fn read_as_mount(mount: &Path) -> Result<Option<Vec<CertificateDer<'static>>>, TlsError> {
    read_checked_roots_from(mount, BUNDLE, MountMode::PlatformMount, |_| Ok(true))
}

fn open_directory(path: &Path) -> OwnedFd {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open test directory")
}

#[test]
fn the_kubelets_mount_is_read_and_its_links_followed_inside_it() {
    let mount = kubelet_mount();
    assert_eq!(read_as_mount(mount.path()).unwrap().unwrap().len(), 1);
    // Kubelet creates ConfigMap tmpfs mount roots with 0777/2777 mode bits
    // while mounting them MS_RDONLY (verified by platform_mount) and setting
    // the ca.crt file itself to 0444.
    chmod(mount.path(), 0o777);
    assert_eq!(read_as_mount(mount.path()).unwrap().unwrap().len(), 1);
}

/// #5523: with nothing mounted at the path, a valid bundle put there, owned
/// by a user the reader accepts, is not read.
#[test]
fn a_bundle_planted_in_a_plain_directory_is_ignored_for_platform_mount() {
    let planted = kubelet_mount();
    assert_eq!(
        read_as_mount(planted.path()).unwrap().unwrap().len(),
        1,
        "a valid bundle"
    );
    assert_eq!(
        read_mounted_optional_roots_sync(planted.path(), BUNDLE),
        Ok(None)
    );
}

/// On a path that is not the platform's mount nothing is inspected further,
/// so what would stop the start on the mount does not stop it here.
#[test]
fn only_the_platforms_mount_is_held_to_the_fatal_checks() {
    let writable = tempfile::tempdir().unwrap();
    std::fs::write(writable.path().join(BUNDLE), ca_pem()).unwrap();
    chmod(&writable.path().join(BUNDLE), 0o666);
    chmod(writable.path(), 0o755);
    assert!(
        read_as_mount(writable.path()).is_err(),
        "fatal on the mount"
    );
    assert_eq!(
        read_checked_roots_from(writable.path(), BUNDLE, MountMode::PlatformMount, |_| Ok(
            false
        )),
        Ok(None)
    );
    let malformed = tempfile::tempdir().unwrap();
    std::fs::write(malformed.path().join(BUNDLE), "not a certificate").unwrap();
    chmod(&malformed.path().join(BUNDLE), 0o444);
    chmod(malformed.path(), 0o755);
    assert!(
        read_as_mount(malformed.path()).is_err(),
        "fatal on the mount"
    );
    assert_eq!(
        read_checked_roots_from(malformed.path(), BUNDLE, MountMode::PlatformMount, |_| Ok(
            false
        )),
        Ok(None)
    );
}

#[test]
fn a_mount_root_is_told_from_a_directory_inside_a_filesystem() {
    assert!(is_mount_root(&open_directory(Path::new("/"))).unwrap());
    let plain = tempfile::tempdir().unwrap();
    let plain = open_directory(plain.path());
    assert!(!is_mount_root(&plain).unwrap());
    assert!(!is_read_only(&plain).unwrap());
    assert!(!platform_mount(&plain).unwrap());
}

/// The positive side of the real check, on whatever read-only mounts this
/// machine has (`/sys`, in a container; often none on a workstation).
#[test]
fn a_read_only_mount_root_is_the_platforms_kind_of_mount() {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    for line in mounts.lines() {
        let mut fields = line.split(' ');
        let (Some(point), Some(options)) = (fields.nth(4), fields.next()) else {
            continue;
        };
        if !options.split(',').any(|option| option == "ro") || point.contains('\\') {
            continue;
        }
        let Ok(directory) = rustix::fs::open(
            point,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        // A mount hidden under a later one opens as the later one.
        if !is_read_only(&directory).unwrap() {
            continue;
        }
        assert!(platform_mount(&directory).unwrap(), "{point}");
    }
}

#[test]
fn no_mount_or_no_bundle_is_no_extra_root() {
    let mount = tempfile::tempdir().unwrap();
    chmod(mount.path(), 0o755);
    assert_eq!(read_as_mount(&mount.path().join("absent")), Ok(None));
    assert_eq!(read_as_mount(mount.path()), Ok(None));
}

#[test]
fn a_bundle_the_workload_could_write_is_refused() {
    for mode in [0o464, 0o446, 0o666] {
        let mount = tempfile::tempdir().unwrap();
        std::fs::write(mount.path().join(BUNDLE), ca_pem()).unwrap();
        chmod(&mount.path().join(BUNDLE), mode);
        chmod(mount.path(), 0o755);
        assert_eq!(
            read_as_mount(mount.path()),
            Err(TlsError::Files),
            "{mode:o}"
        );
    }
}

#[tokio::test]
async fn read_optional_roots_refuses_writable_file_or_directory_and_escaping_links() {
    // Group- or world-writable file in a non-mount directory.
    for mode in [0o464, 0o446, 0o666] {
        let dir = tempfile::tempdir().unwrap();
        chmod(dir.path(), 0o755);
        let path = dir.path().join(BUNDLE);
        std::fs::write(&path, ca_pem()).unwrap();
        chmod(&path, mode);
        assert_eq!(
            read_optional_roots(&path).await,
            Err(TlsError::Files),
            "file mode {mode:o}"
        );
    }

    // Group- or world-writable directory when not a read-only mount root.
    for mode in [0o775, 0o757, 0o777] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(BUNDLE);
        std::fs::write(&path, ca_pem()).unwrap();
        chmod(&path, 0o444);
        chmod(dir.path(), mode);
        assert_eq!(
            read_optional_roots(&path).await,
            Err(TlsError::Files),
            "dir mode {mode:o}"
        );
    }

    // Link leaving the directory is refused.
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join(BUNDLE), ca_pem()).unwrap();
    chmod(&outside.path().join(BUNDLE), 0o444);
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o755);
    symlink(outside.path().join(BUNDLE), dir.path().join(BUNDLE)).unwrap();
    assert_eq!(
        read_optional_roots(&dir.path().join(BUNDLE)).await,
        Err(TlsError::Files)
    );

    // Kubelet-style link staying inside the directory is followed.
    let mount = kubelet_mount();
    assert_eq!(
        read_optional_roots(&mount.path().join(BUNDLE))
            .await
            .unwrap()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_link_that_leaves_the_mount_is_refused() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join(BUNDLE), ca_pem()).unwrap();
    chmod(&outside.path().join(BUNDLE), 0o444);
    let mount = tempfile::tempdir().unwrap();
    symlink(outside.path().join(BUNDLE), mount.path().join(BUNDLE)).unwrap();
    chmod(mount.path(), 0o755);
    assert_eq!(read_as_mount(mount.path()), Err(TlsError::Files));
    // The mount path itself must not be a link.
    let real = kubelet_mount();
    let linked = tempfile::tempdir().unwrap();
    symlink(real.path(), linked.path().join("mount")).unwrap();
    assert_eq!(
        read_as_mount(&linked.path().join("mount")),
        Err(TlsError::Files)
    );
}

#[test]
fn a_kernel_without_openat2_reads_no_bundle_rather_than_open_it_plainly() {
    assert!(matches!(bundle_or_none(Err(Errno::NOSYS)), Ok(None)));
    // Flags the kernel does not know: containment can't be confirmed.
    assert!(matches!(bundle_or_none(Err(Errno::INVAL)), Ok(None)));
    assert!(matches!(bundle_or_none(Err(Errno::NOENT)), Ok(None)));
    assert!(matches!(bundle_or_none(Err(Errno::XDEV)), Err(Errno::XDEV)));
}
