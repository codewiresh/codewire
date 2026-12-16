//! The hosted daemon's egress trust (#6072): the first egress session's
//! trust frame, installed before the daemon serves, as a local guest's PID 1
//! installs its boot's (`codewire_vmm_guest_probe::guest::egress_trust`).
//!
//! With a CA, [`HOSTED_EGRESS_TRUST_CA_PATH`] holds it,
//! [`HOSTED_EGRESS_TRUST_BUNDLE_PATH`] the container's own system bundle
//! followed by it, and [`HOSTED_EGRESS_TRUST_CA_DIR`] a single-path
//! `SSL_CERT_DIR` merging the CA under its subject-hash name with live
//! symlinks to `/etc/ssl/certs` entries, and the bind's interception is marked
//! so that every launch names them (`codewire_daemon::env`). Without one, the
//! CA path holds a comment and nothing is named. A trust that is not a CA
//! certificate, or a file that can't be written, stops the daemon before it
//! serves: an intercepted Sandbox whose agents can't trust their front door
//! fails closed at once rather than at every request.
//!
//! The files are in the Sandbox's own run directory. A workload that
//! replaces them changes only its own trust, which it can do with its own
//! variables anyway; that is within the Sandbox's trust boundary.

use std::path::Path;

use anyhow::Context as _;
use codewire_access::Interception;
use codewire_daemon_proto::{
    HOSTED_EGRESS_TRUST_BUNDLE_PATH, HOSTED_EGRESS_TRUST_CA_DIR, HOSTED_EGRESS_TRUST_CA_PATH,
    HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH, HOSTED_EGRESS_TRUST_READY_PATH,
};
use codewire_network_session::EgressTrust;
use codewire_vmm_guest_probe::EgressCaCertificate;

/// Verify the read-only trust files already published by a `gvisor` Pod's
/// pinned `egress-tunnel` native sidecar (#6935), and mark `interception` when
/// a CA certificate is present.
pub(crate) fn verify_sidecar_trust(interception: &mut Option<Interception>) -> anyhow::Result<()> {
    verify_sidecar_trust_at(
        interception,
        Path::new(HOSTED_EGRESS_TRUST_READY_PATH),
        Path::new(HOSTED_EGRESS_TRUST_CA_PATH),
    )
}

fn verify_sidecar_trust_at(
    interception: &mut Option<Interception>,
    ready_path: &Path,
    ca_path: &Path,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        ready_path.is_file(),
        "gVisor egress sidecar ready marker {} is missing; refusing to serve",
        ready_path.display()
    );
    let ca_text = std::fs::read_to_string(ca_path)
        .with_context(|| format!("read sidecar egress trust file {}", ca_path.display()))?;
    let has_cert = ca_text.contains("-----BEGIN CERTIFICATE-----");
    match (interception.take(), has_cert) {
        (Some(intercepted), true) => {
            *interception = Some(intercepted.with_hosted_ca_installed());
            tracing::info!("gVisor sidecar egress CA verified; launches trust the front door");
            Ok(())
        }
        (Some(_), false) => anyhow::bail!(
            "this Sandbox is intercepted, but the gVisor egress sidecar installed no CA in {}; refusing to serve",
            ca_path.display()
        ),
        (None, _) => Ok(()),
    }
}

/// Install `trust` at the hosted trust paths and mark the bind's
/// `interception` when it carries a CA.
pub(crate) fn install_trust(
    trust: &EgressTrust,
    interception: &mut Option<Interception>,
) -> anyhow::Result<()> {
    install_trust_at(
        trust,
        interception,
        Path::new(HOSTED_EGRESS_TRUST_CA_PATH),
        Path::new(HOSTED_EGRESS_TRUST_BUNDLE_PATH),
        Path::new(HOSTED_EGRESS_TRUST_CA_DIR),
        Path::new(HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH),
    )
}

fn install_trust_at(
    trust: &EgressTrust,
    interception: &mut Option<Interception>,
    ca_path: &Path,
    bundle_path: &Path,
    ca_directory: &Path,
    cacerts_path: &Path,
) -> anyhow::Result<()> {
    let certificate = match trust {
        EgressTrust::None => None,
        EgressTrust::Ca(der) => Some(
            EgressCaCertificate::from_der(der.clone())
                .context("the egress trust frame is not a CA certificate")?,
        ),
    };
    codewire_vmm_guest_probe::guest::egress_trust::publish_hosted(
        certificate.as_ref(),
        ca_path,
        bundle_path,
        ca_directory,
        cacerts_path,
    )?;
    if certificate.is_none() {
        return Ok(());
    }
    match interception.take() {
        Some(intercepted) => {
            *interception = Some(intercepted.with_hosted_ca_installed());
            tracing::info!("hosted egress CA installed; launches trust the front door");
        }
        // A Pod admitted with a CA whose bind recorded no interception: the
        // front door intercepts nothing for it, so nothing needs the CA.
        None => tracing::info!("hosted egress CA installed for a bind that is not intercepted"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_der() -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn intercepted() -> Option<Interception> {
        Some(Interception::new(None))
    }

    fn installed(interception: &Option<Interception>) -> bool {
        interception
            .as_ref()
            .is_some_and(Interception::hosted_ca_installed)
    }

    struct Paths {
        _root: tempfile::TempDir,
        ca: std::path::PathBuf,
        bundle: std::path::PathBuf,
        directory: std::path::PathBuf,
        cacerts: std::path::PathBuf,
    }

    fn paths() -> Paths {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("egress-trust");
        Paths {
            ca: directory.join("ca.pem"),
            bundle: directory.join("ca-certificates.crt"),
            directory: directory.join("ca.d"),
            cacerts: directory.join("cacerts.jks"),
            _root: root,
        }
    }

    fn install(
        trust: &EgressTrust,
        interception: &mut Option<Interception>,
        paths: &Paths,
    ) -> anyhow::Result<()> {
        install_trust_at(
            trust,
            interception,
            &paths.ca,
            &paths.bundle,
            &paths.directory,
            &paths.cacerts,
        )
    }

    /// Regular files (non-symlinks) in the merged CA directory, by name and contents.
    fn regular_files(paths: &Paths) -> Vec<(String, String)> {
        std::fs::read_dir(&paths.directory)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let meta = std::fs::symlink_metadata(entry.path()).unwrap();
                meta.is_file().then(|| {
                    (
                        entry.file_name().into_string().unwrap(),
                        std::fs::read_to_string(entry.path()).unwrap(),
                    )
                })
            })
            .collect()
    }

    #[test]
    fn an_intercepted_daemon_installs_its_ca_before_it_serves_and_its_launches_name_it() {
        let paths = paths();
        let mut interception = intercepted();
        let der = ca_der();
        install(&EgressTrust::Ca(der.clone()), &mut interception, &paths).unwrap();

        let certificate = EgressCaCertificate::from_der(der).unwrap();
        let pem = certificate.to_pem();
        assert_eq!(std::fs::read_to_string(&paths.ca).unwrap(), pem);
        assert!(
            std::fs::read_to_string(&paths.bundle)
                .unwrap()
                .ends_with(&pem)
        );
        // The front-door CA is the sole regular file (under its subject hash),
        // alongside live symlinks to `/etc/ssl/certs` (including the bundle).
        assert_eq!(
            regular_files(&paths),
            [(format!("{}.0", certificate.subject_hash().unwrap()), pem)]
        );
        assert_eq!(
            std::fs::read_link(paths.directory.join("ca-certificates.crt")).unwrap(),
            Path::new("/etc/ssl/certs/ca-certificates.crt")
        );
        let jks = std::fs::read(&paths.cacerts).unwrap();
        assert_eq!(&jks[..4], &0xFEED_FEEDu32.to_be_bytes());
        assert!(
            installed(&interception),
            "an intercepted daemon that installed its CA must name it in its launches"
        );
    }

    #[test]
    fn without_a_ca_the_trust_file_is_a_comment_and_nothing_is_named() {
        let paths = paths();
        std::fs::create_dir_all(&paths.directory).unwrap();
        std::fs::write(&paths.bundle, "stale").unwrap();
        std::fs::write(&paths.cacerts, "stale").unwrap();
        std::fs::write(paths.directory.join("stale.0"), "stale").unwrap();
        let mut interception = intercepted();
        install(&EgressTrust::None, &mut interception, &paths).unwrap();

        let comment = std::fs::read_to_string(&paths.ca).unwrap();
        assert!(comment.starts_with('#') && !comment.contains("BEGIN CERTIFICATE"));
        assert!(!paths.bundle.exists());
        assert!(!paths.cacerts.exists());
        assert!(std::fs::symlink_metadata(&paths.directory).is_err());
        assert!(!installed(&interception));
    }

    #[test]
    fn a_trust_that_is_not_a_ca_certificate_stops_the_daemon() {
        let paths = paths();
        let mut interception = intercepted();
        let error =
            install(&EgressTrust::Ca(vec![0x30; 4]), &mut interception, &paths).unwrap_err();
        assert!(format!("{error:#}").contains("not a CA certificate"));
        assert!(!paths.ca.exists());
        assert!(!installed(&interception));
    }

    /// A symlink in the hashed directory's place is removed and replaced,
    /// never followed: its target keeps what it held.
    #[test]
    fn a_symlink_in_place_of_the_ca_directory_is_never_followed() {
        let paths = paths();
        let outside = paths._root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "outside").unwrap();
        std::fs::create_dir_all(paths.directory.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &paths.directory).unwrap();
        let mut interception = intercepted();
        install(&EgressTrust::Ca(ca_der()), &mut interception, &paths).unwrap();
        assert!(
            std::fs::symlink_metadata(&paths.directory)
                .unwrap()
                .is_dir()
        );
        assert_eq!(regular_files(&paths).len(), 1);
        assert_eq!(
            std::fs::read_link(paths.directory.join("ca-certificates.crt")).unwrap(),
            Path::new("/etc/ssl/certs/ca-certificates.crt")
        );
        assert_eq!(
            std::fs::read_dir(&outside)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            ["keep"]
        );
    }

    #[test]
    fn a_trust_file_that_cannot_be_written_stops_the_daemon() {
        let root = tempfile::tempdir().unwrap();
        // The trust directory's parent is a file, so nothing can be created.
        let blocked = root.path().join("run");
        std::fs::write(&blocked, "").unwrap();
        let mut interception = intercepted();
        let result = install_trust_at(
            &EgressTrust::Ca(ca_der()),
            &mut interception,
            &blocked.join("egress-trust/ca.pem"),
            &blocked.join("egress-trust/ca-certificates.crt"),
            &blocked.join("egress-trust/ca.d"),
            &blocked.join("egress-trust/cacerts.jks"),
        );
        assert!(result.is_err());
        assert!(!installed(&interception));
    }

    #[test]
    fn sidecar_trust_verifies_ready_marker_and_installed_ca() {
        let paths = paths();
        let ready = paths.ca.parent().unwrap().join("ready");
        let mut no_interception = None;
        install(&EgressTrust::Ca(ca_der()), &mut no_interception, &paths).unwrap();
        // Missing ready marker fails closed.
        let mut interception = intercepted();
        assert!(verify_sidecar_trust_at(&mut interception, &ready, &paths.ca).is_err());
        assert!(!installed(&interception));
        // With ready marker and CA certificate, interception is marked installed.
        std::fs::write(&ready, b"ready\n").unwrap();
        verify_sidecar_trust_at(&mut interception, &ready, &paths.ca).unwrap();
        assert!(installed(&interception));
    }

    #[test]
    fn sidecar_trust_fails_closed_when_intercepted_without_ca() {
        let paths = paths();
        let ready = paths.ca.parent().unwrap().join("ready");
        let mut no_interception = None;
        install(&EgressTrust::None, &mut no_interception, &paths).unwrap();
        std::fs::write(&ready, b"ready\n").unwrap();
        let mut interception = intercepted();
        assert!(verify_sidecar_trust_at(&mut interception, &ready, &paths.ca).is_err());
        assert!(!installed(&interception));
        // Non-intercepted bind succeeds with comment-only trust file.
        let mut plain = None;
        verify_sidecar_trust_at(&mut plain, &ready, &paths.ca).unwrap();
    }
}
