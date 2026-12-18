use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use super::*;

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

#[test]
fn a_measured_workspace_or_a_daemon_outside_broker_mode_reads_no_bundle() {
    let mount = kubelet_mount();
    for (broker, measured) in [(true, true), (false, false)] {
        assert!(
            derp_extra_roots(broker, measured, mount.path(), BUNDLE)
                .unwrap()
                .is_empty()
        );
    }
}

/// #5523: with nothing mounted at the path, a valid bundle put there, owned
/// by a user the reader accepts, is not read, and the start goes on.
#[test]
fn a_bundle_planted_in_a_plain_directory_is_ignored() {
    let planted = kubelet_mount();
    assert!(
        derp_extra_roots(true, false, planted.path(), BUNDLE)
            .unwrap()
            .is_empty()
    );
}
