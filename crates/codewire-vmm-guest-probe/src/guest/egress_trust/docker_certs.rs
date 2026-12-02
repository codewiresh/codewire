//! Per-host Docker registry TLS trust (`/etc/docker/certs.d/<host>/ca.crt`)
//! for bound registry credentials (#5967; docs/dev/SECRETS-AND-CREDENTIALS.md,
//! "Guest Docker projection and trust").
//!
//! `dockerd` ignores `NODE_EXTRA_CA_CERTS` and reads per-registry CA roots from
//! `/etc/docker/certs.d/<host>/ca.crt`. Codewire installs the environment's
//! interception CA ONLY for the environment's bound registry hosts (and token
//! host), never globally, tracks the hosts it installed in a marker file so
//! user-owned `certs.d` entries are preserved, and refuses symlinks.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use codewire_access::BoundHost;

use crate::EgressCaCertificate;

const MANAGED_HOSTS_FILE: &str = ".codewire-managed-hosts";
const DOCKER_CA_FILE: &str = "ca.crt";
const DIR_MODE: u32 = 0o755;
const CERT_MODE: u32 = 0o444;

/// Install `<certs_root>/<host>/ca.crt` for each canonical bound host in
/// `hosts` when `certificate` is `Some`, and remove any previously managed
/// host directories that are no longer bound (or all managed entries when
/// `certificate` is `None` or `hosts` is empty). User-owned directories under
/// `certs_root` that Codewire did not create are never modified or deleted.
pub fn publish_docker_registry_certs(
    certs_root: &Path,
    hosts: &[BoundHost],
    certificate: Option<&EgressCaCertificate>,
) -> Result<()> {
    let desired: BTreeSet<String> = match certificate {
        Some(_) => hosts.iter().map(|host| host.as_str().to_owned()).collect(),
        None => BTreeSet::new(),
    };
    if desired.is_empty() && !certs_root.exists() {
        return Ok(());
    }
    ensure_real_directory(certs_root)?;

    let marker_path = certs_root.join(MANAGED_HOSTS_FILE);
    let previous = read_managed_hosts(&marker_path)?;

    // Remove previously managed hosts that are no longer desired.
    for old_host in &previous {
        if !desired.contains(old_host) {
            remove_managed_host(certs_root, old_host)?;
        }
    }

    let Some(certificate) = certificate.filter(|_| !desired.is_empty()) else {
        match fs::remove_file(&marker_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("remove {}", marker_path.display()));
            }
        }
        return Ok(());
    };

    let pem = certificate.to_pem();
    for host in &desired {
        let host_dir = certs_root.join(host);
        ensure_real_directory(&host_dir)?;
        let cert_path = host_dir.join(DOCKER_CA_FILE);
        refuse_symlink(&cert_path)?;
        super::super::write_durable(&cert_path, pem.as_bytes(), CERT_MODE)
            .with_context(|| format!("write Docker registry CA for {host}"))?;
    }

    let marker_body = desired.into_iter().collect::<Vec<_>>().join("\n");
    refuse_symlink(&marker_path)?;
    super::super::write_durable(&marker_path, marker_body.as_bytes(), CERT_MODE)
        .context("write managed Docker registry hosts marker")?;
    Ok(())
}

fn ensure_real_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("{} is a symlink, refusing to follow", path.display());
        }
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => bail!("{} exists and is not a directory", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            super::super::create_dir(path, DIR_MODE)
                .with_context(|| format!("create {}", path.display()))
        }
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn refuse_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("{} is a symlink, refusing to follow", path.display());
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn read_managed_hosts(marker_path: &Path) -> Result<BTreeSet<String>> {
    refuse_symlink(marker_path)?;
    let contents = match fs::read_to_string(marker_path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", marker_path.display()));
        }
    };
    // Only accept lines that are safe single-component canonical hostnames.
    let hosts = contents
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.contains('/')
                && !line.contains('\\')
                && *line != "."
                && *line != ".."
        })
        .map(str::to_owned)
        .collect();
    Ok(hosts)
}

fn remove_managed_host(certs_root: &Path, host: &str) -> Result<()> {
    let host_dir = certs_root.join(host);
    match fs::symlink_metadata(&host_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("{} is a symlink, refusing to follow", host_dir.display());
        }
        Ok(meta) if meta.is_dir() => {
            let cert_path = host_dir.join(DOCKER_CA_FILE);
            refuse_symlink(&cert_path)?;
            match fs::remove_file(&cert_path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("remove {}", cert_path.display()));
                }
            }
            // Remove host directory only if empty so any extra user files stay safe.
            match fs::remove_dir(&host_dir) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("remove {}", host_dir.display()));
                }
            }
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", host_dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_access::ReservedHosts;

    fn host(name: &str) -> BoundHost {
        BoundHost::parse(name, &ReservedHosts::default()).unwrap()
    }

    fn test_cert() -> EgressCaCertificate {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        EgressCaCertificate::from_der(cert.der().to_vec()).unwrap()
    }

    #[test]
    fn publishes_ca_only_for_bound_hosts_and_preserves_user_certs() {
        let dir = tempfile::tempdir().unwrap();
        let certs_root = dir.path().join("certs.d");
        let user_dir = certs_root.join("user-own.example");
        fs::create_dir_all(&user_dir).unwrap();
        fs::write(user_dir.join("ca.crt"), b"user-ca").unwrap();

        let cert = test_cert();
        let hosts = vec![host("registry-1.docker.io"), host("auth.docker.io")];
        publish_docker_registry_certs(&certs_root, &hosts, Some(&cert)).unwrap();

        assert_eq!(
            fs::read_to_string(certs_root.join("registry-1.docker.io/ca.crt")).unwrap(),
            cert.to_pem()
        );
        assert_eq!(
            fs::read_to_string(certs_root.join("auth.docker.io/ca.crt")).unwrap(),
            cert.to_pem()
        );
        // Unbound host gets no directory; user's own CA is untouched.
        assert!(!certs_root.join("ghcr.io").exists());
        assert_eq!(fs::read(user_dir.join("ca.crt")).unwrap(), b"user-ca");

        // Removing auth.docker.io cleans up only auth.docker.io.
        publish_docker_registry_certs(&certs_root, &[host("registry-1.docker.io")], Some(&cert))
            .unwrap();
        assert!(certs_root.join("registry-1.docker.io/ca.crt").exists());
        assert!(!certs_root.join("auth.docker.io").exists());
        assert_eq!(fs::read(user_dir.join("ca.crt")).unwrap(), b"user-ca");

        // Clearing CA removes all managed hosts while leaving user cert intact.
        publish_docker_registry_certs(&certs_root, &[], None).unwrap();
        assert!(!certs_root.join("registry-1.docker.io").exists());
        assert!(!certs_root.join(MANAGED_HOSTS_FILE).exists());
        assert_eq!(fs::read(user_dir.join("ca.crt")).unwrap(), b"user-ca");
    }

    #[test]
    fn refuses_symlinked_certs_root_or_host_directory() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let cert = test_cert();

        // Symlinked root is refused.
        let link_root = dir.path().join("certs-link");
        std::os::unix::fs::symlink(&outside, &link_root).unwrap();
        assert!(
            publish_docker_registry_certs(&link_root, &[host("ghcr.io")], Some(&cert)).is_err()
        );

        // Symlinked host directory is refused.
        let real_root = dir.path().join("certs-real");
        fs::create_dir_all(&real_root).unwrap();
        std::os::unix::fs::symlink(&outside, real_root.join("ghcr.io")).unwrap();
        assert!(
            publish_docker_registry_certs(&real_root, &[host("ghcr.io")], Some(&cert)).is_err()
        );
        assert!(!outside.join("ca.crt").exists());
    }
}
