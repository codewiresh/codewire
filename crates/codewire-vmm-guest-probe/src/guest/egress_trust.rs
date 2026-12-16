//! The workspace's trust in this boot's TLS front door (#3999).
//!
//! When the seed carries the front door's CA certificate, PID 1 publishes
//! two files in the container control directory, which the workspace sees
//! read-only at `/run/codewire-host`:
//!
//! - `egress-ca.pem`, the CA alone, which `NODE_EXTRA_CA_CERTS` names unless
//!   the image or project set it ([`TRUST_ENVIRONMENT`]). It adds to Node's
//!   own roots rather than replacing them, and covers Claude Code;
//! - `ca-certificates.crt`, the image's own system bundle followed by the CA,
//!   which `REQUESTS_CA_BUNDLE` names whenever the boot has a CA (because
//!   Python `requests` / `certifi` ignores `SSL_CERT_DIR`; the daemon refreshes
//!   this bundle when `update-ca-certificates` updates the system bundle after
//!   boot, #7611), and which `CODEX_CA_CERTIFICATE` names while the Codex
//!   client is selected ([`CODEX_TRUST_ENVIRONMENT`]). Codex ignores the Node
//!   variable, and the bundle serves whether Codex adds the file to its roots
//!   or replaces them with it (#5447). Git's
//!   `http.https://github.com/.sslCAInfo` names it too while the boot binds
//!   GitHub's hosts, which applies to `https://github.com/` URLs alone (the
//!   projection's, #4001). `SSL_CERT_FILE` is never set: it replaces every
//!   tool's trust store, so a CA the user adds after boot would silently stop
//!   being trusted;
//! - `egress-ca.d`, a single `SSL_CERT_DIR` directory holding the CA under its
//!   OpenSSL subject-hash name (`<hash>.0`) alongside live symlinks to the
//!   image's `/etc/ssl/certs` entries (always including a live
//!   `ca-certificates.crt -> /etc/ssl/certs/ca-certificates.crt` symlink)
//!   ([`TRUST_ENVIRONMENT`], #4001, #7610). Naming one directory rather than a
//!   colon-separated pair keeps OpenSSL, `curl`, Python, Go (`gh`, `agy`), and
//!   Rust CLIs using `openssl-probe` / `rustls-native-certs` (`fj`) all
//!   trusting both the image's roots and the front door while leaving
//!   `/etc/ssl/certs` untouched for post-boot `update-ca-certificates`.
//!
//! Nothing is mounted over the image's own trust store and its layer is
//! never written, so `update-ca-certificates` in the workspace keeps working
//! and the sealed container configuration does not change with the CA. An
//! image without a system bundle gets the CA alone in the bundle.
//!
//! The image's bundle is read through the merged root with every path
//! component resolved inside it, so a symlink in the image can never make
//! PID 1 copy one of the guest's own files into the bundle.
//!
//! A hosted daemon publishes the same three from its first egress session
//! instead ([`publish_hosted`]), at its own paths.
//!
//! Without a CA in the seed nothing is published: the boot is exactly as
//! before interception existed. A restored boot publishes from its own seed
//! before the workspace thaws, and removes the files when it has no CA.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use codewire_access::{ManagedCredentialClient, ManagedCredentialClients};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawDir, ResolveFlags, openat2, statat};

use crate::EgressCaCertificate;

mod docker_certs;
pub use docker_certs::publish_docker_registry_certs;

/// The image's certificate directory, relative to its root.
const IMAGE_CERT_DIR_RELATIVE: &str = "etc/ssl/certs";
/// The same directory as workspace processes see it.
const IMAGE_CERT_DIR_WORKSPACE: &str = "/etc/ssl/certs";
/// The system bundle filename under [`IMAGE_CERT_DIR_WORKSPACE`].
const IMAGE_TRUST_BUNDLE_FILENAME: &str = "ca-certificates.crt";
/// The image's system bundle, relative to its root.
const IMAGE_TRUST_BUNDLE_RELATIVE: &str = "etc/ssl/certs/ca-certificates.crt";
/// Typical Linux `/etc/ssl/certs` holds ~300-400 entries; bound symlink
/// creation against hostile images.
const MAX_IMAGE_CERT_DIR_ENTRIES: usize = 4096;
/// The published CA alone, in the control directory.
pub(super) const CONTAINER_EGRESS_CA_PATH: &str = "/run/codewire/container/egress-ca.pem";
/// The same file as the workspace sees it.
pub(crate) const WORKSPACE_EGRESS_CA_PATH: &str = "/run/codewire-host/egress-ca.pem";
/// The published bundle, in the control directory.
pub(super) const CONTAINER_TRUST_BUNDLE_PATH: &str = "/run/codewire/container/ca-certificates.crt";
/// The same bundle as the workspace sees it.
pub(crate) const WORKSPACE_TRUST_BUNDLE_PATH: &str =
    codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH;
/// The published JKS v2 truststore, in the control directory (#7993).
pub(super) const CONTAINER_JAVA_CACERTS_PATH: &str = "/run/codewire/container/cacerts.jks";
/// The same JKS truststore as the workspace sees it.
pub(crate) const WORKSPACE_JAVA_CACERTS_PATH: &str =
    codewire_daemon_proto::LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH;
/// The merged certificate directory holding the front-door CA (`<hash>.0`) and
/// live symlinks to `/etc/ssl/certs/*`, in the control directory. The
/// workspace sees it as [`WORKSPACE_EGRESS_CA_DIR`].
pub(super) const CONTAINER_EGRESS_CA_DIR: &str = "/run/codewire/container/egress-ca.d";
/// The same directory as the workspace sees it.
pub(crate) const WORKSPACE_EGRESS_CA_DIR: &str = "/run/codewire-host/egress-ca.d";
/// What a boot with a CA sets for the workspace, unless the image or the
/// project already sets the name: then that tool does not trust the front
/// door, and its intercepted connections fail their TLS handshake.
/// `SSL_CERT_DIR` names a single merged directory (never colon-separated) so
/// OpenSSL, `curl`, Python, Go (`gh`, `agy`), and Rust CLIs using
/// `openssl-probe` / `rustls-native-certs` (`fj`) all trust both the image's
/// roots and the front door without replacing roots added after boot (#4001,
/// #4003, #7610).
/// `REQUESTS_CA_BUNDLE` names the merged bundle because Python `requests`
/// defaults to `certifi.where()` and ignores `SSL_CERT_DIR` (#7611).
pub(crate) const TRUST_ENVIRONMENT: [(&str, &str); 5] = [
    ("NODE_EXTRA_CA_CERTS", WORKSPACE_EGRESS_CA_PATH),
    ("SSL_CERT_DIR", WORKSPACE_EGRESS_CA_DIR),
    ("REQUESTS_CA_BUNDLE", WORKSPACE_TRUST_BUNDLE_PATH),
    ("DENO_CERT", WORKSPACE_TRUST_BUNDLE_PATH),
    ("AWS_CA_BUNDLE", WORKSPACE_TRUST_BUNDLE_PATH),
];
/// What a boot with a CA also sets while the Codex client is selected, on
/// the same terms.
pub(crate) const CODEX_TRUST_ENVIRONMENT: [(&str, &str); 1] =
    [("CODEX_CA_CERTIFICATE", WORKSPACE_TRUST_BUNDLE_PATH)];
/// Cargo's embedded `libgit2` ignores `GIT_CONFIG_*` `sslCAInfo` and
/// credential helpers; routing Git fetches through the `git` CLI lets Cargo
/// honor both while GitHub's hosts are bound, without replacing any CA store.
pub(crate) const CARGO_GIT_CLI_ENVIRONMENT: [(&str, &str); 1] =
    [("CARGO_NET_GIT_FETCH_WITH_CLI", "true")];
/// A system bundle is a few hundred KiB; anything far larger is not one.
const MAX_IMAGE_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
const PUBLISHED_MODE: u32 = 0o444;

const RESOLVE_IN_IMAGE: ResolveFlags = ResolveFlags::IN_ROOT
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// This boot's active plan with [`TRUST_ENVIRONMENT`] (`NODE_EXTRA_CA_CERTS`,
/// `SSL_CERT_DIR`, and `REQUESTS_CA_BUNDLE`) when it has a CA,
/// [`CODEX_TRUST_ENVIRONMENT`] while `clients` holds Codex, and
/// [`CARGO_GIT_CLI_ENVIRONMENT`] while `clients` holds GitHub.
pub(super) fn with_trust_environment(
    plan: crate::workspace_plan::WorkspacePlan,
    certificate: Option<&EgressCaCertificate>,
    clients: ManagedCredentialClients,
) -> Result<crate::workspace_plan::WorkspacePlan> {
    if certificate.is_none() {
        return Ok(plan);
    }
    let codex: &[(&str, &str)] = if clients.contains(ManagedCredentialClient::Codex)
        || clients.contains(ManagedCredentialClient::OpenAi)
    {
        &CODEX_TRUST_ENVIRONMENT
    } else {
        &[]
    };
    let cargo_git: &[(&str, &str)] = if clients.contains(ManagedCredentialClient::GitHub) {
        &CARGO_GIT_CLI_ENVIRONMENT
    } else {
        &[]
    };
    let (mut plan, kept) = plan
        .with_environment_defaults(&[TRUST_ENVIRONMENT.as_slice(), codex, cargo_git].concat())
        .context("point the workspace at the egress CA")?;
    apply_workspace_java_tool_options(&mut plan);
    for name in kept {
        eprintln!(
            "codewire guest: the image or project sets {name}, so it is kept and that tool does not trust the egress front door"
        );
    }
    // Git reads this variable after its configuration, so it replaces the
    // projection's `sslCAInfo` for GitHub too.
    if clients.contains(ManagedCredentialClient::GitHub)
        && plan
            .environment
            .iter()
            .any(|entry| entry.starts_with("GIT_SSL_CAINFO="))
    {
        eprintln!(
            "codewire guest: the image or project sets GIT_SSL_CAINFO, so Git does not trust the egress front door"
        );
    }
    Ok(plan)
}

fn apply_workspace_java_tool_options(plan: &mut crate::workspace_plan::WorkspacePlan) {
    let env_name = codewire_daemon::java_trust::JAVA_TOOL_OPTIONS_ENV;
    let prefix = format!("{env_name}=");
    let existing_index = plan
        .environment
        .iter()
        .rposition(|entry| entry.starts_with(&prefix));
    let existing = existing_index.map(|idx| &plan.environment[idx][prefix.len()..]);
    match codewire_daemon::java_trust::java_tool_options_value(
        existing,
        WORKSPACE_JAVA_CACERTS_PATH,
    ) {
        Some(updated) => match existing_index {
            Some(idx) => plan.environment[idx] = format!("{prefix}{updated}"),
            None => plan.environment.push(format!("{prefix}{updated}")),
        },
        None => {
            eprintln!(
                "codewire guest: the image or project sets {env_name} with javax.net.ssl.trustStore, so it is kept and JVM clients do not trust the egress front door"
            );
        }
    }
}

/// Publish this boot's trust files from its seed's certificate and the
/// image at `merged_root`, or remove them when the boot has no CA. Runs
/// before the workspace starts and, on a restore, before it thaws.
pub(super) fn publish(seed: &crate::Seed, merged_root: &Path) -> Result<()> {
    let certificate = seed.egress_ca();
    publish_ca_directory(Path::new(CONTAINER_EGRESS_CA_DIR), merged_root, certificate)?;
    let Some(certificate) = certificate else {
        for path in [
            CONTAINER_EGRESS_CA_PATH,
            CONTAINER_TRUST_BUNDLE_PATH,
            CONTAINER_JAVA_CACERTS_PATH,
        ] {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).with_context(|| format!("remove {path}")),
            }
        }
        return Ok(());
    };
    let pem = certificate.to_pem();
    let merged = bundle(image_bundle(merged_root), &pem);
    let jks = codewire_daemon::java_trust::build_jks_from_pem(&merged)
        .context("build the workspace Java cacerts truststore")?;
    super::write_durable(
        Path::new(CONTAINER_EGRESS_CA_PATH),
        pem.as_bytes(),
        PUBLISHED_MODE,
    )
    .context("publish the egress CA")?;
    super::write_durable(
        Path::new(CONTAINER_TRUST_BUNDLE_PATH),
        &merged,
        PUBLISHED_MODE,
    )
    .context("publish the workspace trust bundle")?;
    super::write_durable(Path::new(CONTAINER_JAVA_CACERTS_PATH), &jks, PUBLISHED_MODE)
        .context("publish the workspace Java cacerts truststore")
}

/// Replace `directory` with a single-path `SSL_CERT_DIR` holding `certificate`
/// as `<subject-hash>.0` alongside live symlinks to the image's
/// `/etc/ssl/certs` entries (always including a live `ca-certificates.crt`
/// symlink), or remove it without a certificate. The directory is PID 1's own:
/// a symlink in its place is removed, never followed.
fn publish_ca_directory(
    directory: &Path,
    merged_root: &Path,
    certificate: Option<&EgressCaCertificate>,
) -> Result<()> {
    match std::fs::remove_dir_all(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("remove {}", directory.display())),
    }
    let Some(certificate) = certificate else {
        return Ok(());
    };
    let hash = certificate
        .subject_hash()
        .context("name the egress CA by its subject hash")?;
    super::create_dir(directory, 0o755)?;
    let ca_name = format!("{hash}.0");
    super::write_durable(
        &directory.join(&ca_name),
        certificate.to_pem().as_bytes(),
        PUBLISHED_MODE,
    )
    .context("publish the hashed egress CA")?;
    link_image_cert_dir_entries(directory, merged_root, &hash, &ca_name)
}

/// Symlink the image's `/etc/ssl/certs` file and symlink entries into
/// `directory` using their workspace-visible `/etc/ssl/certs/<name>` paths,
/// shifting any entry that collides with `ca_name` to the next free
/// `<hash>.<n>` slot and always ensuring a live `ca-certificates.crt` symlink.
fn link_image_cert_dir_entries(
    directory: &Path,
    merged_root: &Path,
    hash: &str,
    ca_name: &str,
) -> Result<()> {
    let image_entries = image_cert_dir_entries(merged_root);
    let mut used = HashSet::with_capacity(image_entries.len() + 2);
    used.insert(OsString::from(ca_name));
    for name in &image_entries {
        used.insert(name.clone());
    }
    let mut linked_bundle = false;
    for name in &image_entries {
        if name == IMAGE_TRUST_BUNDLE_FILENAME {
            linked_bundle = true;
        }
        let link_name = if name == ca_name {
            // Keep the front-door CA at `<hash>.0` so OpenSSL never stops at a
            // colliding or dangling image entry, while preserving the image CA
            // at the next free `<hash>.<n>` slot.
            next_free_hash_slot(hash, &mut used)
        } else {
            name.clone()
        };
        let target = Path::new(IMAGE_CERT_DIR_WORKSPACE).join(name);
        std::os::unix::fs::symlink(&target, directory.join(&link_name))
            .with_context(|| format!("link image certificate {}", name.to_string_lossy()))?;
    }
    if !linked_bundle {
        let target = Path::new(IMAGE_CERT_DIR_WORKSPACE).join(IMAGE_TRUST_BUNDLE_FILENAME);
        std::os::unix::fs::symlink(&target, directory.join(IMAGE_TRUST_BUNDLE_FILENAME))
            .context("link image trust bundle into CA directory")?;
    }
    Ok(())
}

fn next_free_hash_slot(hash: &str, used: &mut HashSet<OsString>) -> OsString {
    let mut index: u32 = 1;
    loop {
        let candidate = OsString::from(format!("{hash}.{index}"));
        if used.insert(candidate.clone()) {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

/// The image's `/etc/ssl/certs` file and symlink entry names, or empty when
/// the image has none that can be read.
fn image_cert_dir_entries(merged_root: &Path) -> Vec<OsString> {
    match read_image_cert_dir_entries(merged_root) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!(
                "codewire guest: the image's certificate directory is unusable ({error}); CA directory links only the system bundle path"
            );
            Vec::new()
        }
    }
}

fn read_image_cert_dir_entries(merged_root: &Path) -> io::Result<Vec<OsString>> {
    let root = File::open(merged_root)?;
    let dir = match openat2(
        &root,
        IMAGE_CERT_DIR_RELATIVE,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_IN_IMAGE,
    ) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut buf = Vec::with_capacity(8192);
    let mut iter = RawDir::new(&dir, buf.spare_capacity_mut());
    let mut entries = Vec::new();
    while let Some(entry) = iter.next() {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let file_type = match entry.file_type() {
            FileType::Unknown => match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => FileType::from_raw_mode(stat.st_mode),
                Err(_) => continue,
            },
            known => known,
        };
        if !matches!(file_type, FileType::RegularFile | FileType::Symlink) {
            continue;
        }
        if entries.len() >= MAX_IMAGE_CERT_DIR_ENTRIES {
            eprintln!(
                "codewire guest: image certificate directory exceeds {MAX_IMAGE_CERT_DIR_ENTRIES} entries; truncating CA directory links"
            );
            break;
        }
        entries.push(OsString::from(std::ffi::OsStr::from_bytes(name.to_bytes())));
    }
    entries.sort();
    Ok(entries)
}

/// The comment-only CA file of a hosted Sandbox without interception: a
/// launch never names it, and Node loads it silently if a workload does.
const HOSTED_NO_CA: &[u8] = b"# This Sandbox's egress is not intercepted; it has no egress CA.\n";

/// Install a hosted daemon's trust from its first egress session (#6072),
/// before the daemon serves: `ca_path` holds the CA alone, `bundle_path`
/// the image's own system bundle (this container's, read under `/`)
/// followed by the CA, and `ca_directory` a single-path `SSL_CERT_DIR` holding
/// the CA under its subject-hash name alongside live symlinks to
/// `/etc/ssl/certs` entries, as a local guest's `egress-ca.d` (#4001, #7610).
/// Without a CA, `ca_path` holds a comment and the bundle and directory are
/// removed. An error means the daemon must not serve.
pub fn publish_hosted(
    certificate: Option<&EgressCaCertificate>,
    ca_path: &Path,
    bundle_path: &Path,
    ca_directory: &Path,
    cacerts_path: &Path,
) -> Result<()> {
    for path in [ca_path, bundle_path, ca_directory, cacerts_path] {
        let parent = path
            .parent()
            .with_context(|| format!("{} has no parent", path.display()))?;
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    publish_ca_directory(ca_directory, Path::new("/"), certificate)?;
    let Some(certificate) = certificate else {
        for path in [bundle_path, cacerts_path] {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("remove {}", path.display()));
                }
            }
        }
        return super::write_durable(ca_path, HOSTED_NO_CA, PUBLISHED_MODE)
            .context("write the hosted egress trust");
    };
    let pem = certificate.to_pem();
    let merged = bundle(image_bundle(Path::new("/")), &pem);
    let jks = codewire_daemon::java_trust::build_jks_from_pem(&merged)
        .context("build the hosted Java cacerts truststore")?;
    super::write_durable(bundle_path, &merged, PUBLISHED_MODE)
        .context("write the hosted trust bundle")?;
    super::write_durable(cacerts_path, &jks, PUBLISHED_MODE)
        .context("write the hosted Java cacerts truststore")?;
    super::write_durable(ca_path, pem.as_bytes(), PUBLISHED_MODE)
        .context("write the hosted egress CA")
}

/// The image's bundle, then the CA.
fn bundle(image: Option<Vec<u8>>, ca_pem: &str) -> Vec<u8> {
    let mut bundle = image.unwrap_or_default();
    if !bundle.is_empty() && !bundle.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(ca_pem.as_bytes());
    bundle
}

/// The image's system bundle, or `None` when it has none that can be used.
fn image_bundle(merged_root: &Path) -> Option<Vec<u8>> {
    match read_image_bundle(merged_root) {
        Ok(bundle) => bundle,
        Err(error) => {
            eprintln!(
                "codewire guest: the image's trust bundle is unusable ({error}); the workspace trusts only the egress CA"
            );
            None
        }
    }
}

fn read_image_bundle(merged_root: &Path) -> io::Result<Option<Vec<u8>>> {
    let root = File::open(merged_root)?;
    // A path descriptor first: nothing the image put there, such as a device
    // or a FIFO, is opened before it is known to be a regular file.
    let path = match openat2(
        &root,
        IMAGE_TRUST_BUNDLE_RELATIVE,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_IN_IMAGE,
    ) {
        Ok(path) => path,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let stat = rustix::fs::fstat(&path)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || u64::try_from(stat.st_size).map_or(true, |size| size > MAX_IMAGE_BUNDLE_BYTES)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file of bounded size",
        ));
    }
    // Reopen that same file, already resolved inside the image, to read it.
    let file = File::open(format!("/proc/self/fd/{}", path.as_raw_fd()))?;
    let mut bundle = Vec::new();
    file.take(MAX_IMAGE_BUNDLE_BYTES).read_to_end(&mut bundle)?;
    Ok(Some(bundle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate() -> EgressCaCertificate {
        let ca =
            codewire_egress_front_door::EnvironmentCa::generate(["api.anthropic.com"]).unwrap();
        EgressCaCertificate::from_der(ca.certificate_der().to_vec()).unwrap()
    }

    fn image_with(bundle: Option<&[u8]>) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        if let Some(bundle) = bundle {
            std::fs::create_dir_all(root.path().join("etc/ssl/certs")).unwrap();
            std::fs::write(root.path().join(IMAGE_TRUST_BUNDLE_RELATIVE), bundle).unwrap();
        }
        root
    }

    fn codex() -> ManagedCredentialClients {
        ManagedCredentialClients::from_profile_slots(["codex"]).unwrap()
    }

    fn environment_of(plan: &crate::workspace_plan::WorkspacePlan, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        plan.environment
            .iter()
            .find_map(|entry| entry.strip_prefix(&prefix).map(str::to_owned))
    }

    #[test]
    fn a_boot_with_a_ca_points_node_at_it_and_nothing_else() {
        let plain = super::super::tests::test_workspace_plan();
        let plan = with_trust_environment(
            plain.clone(),
            Some(&certificate()),
            ManagedCredentialClients::default(),
        )
        .unwrap();
        assert_eq!(
            environment_of(&plan, "NODE_EXTRA_CA_CERTS").as_deref(),
            Some(WORKSPACE_EGRESS_CA_PATH)
        );
        assert_eq!(
            environment_of(&plan, "SSL_CERT_DIR").as_deref(),
            Some(WORKSPACE_EGRESS_CA_DIR)
        );
        assert!(!environment_of(&plan, "SSL_CERT_DIR").unwrap().contains(':'));
        assert_eq!(
            environment_of(&plan, "REQUESTS_CA_BUNDLE").as_deref(),
            Some(WORKSPACE_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            environment_of(&plan, "DENO_CERT").as_deref(),
            Some(WORKSPACE_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            environment_of(&plan, "AWS_CA_BUNDLE").as_deref(),
            Some(WORKSPACE_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            environment_of(&plan, "JAVA_TOOL_OPTIONS").as_deref(),
            Some(
                "-Djavax.net.ssl.trustStore=/run/codewire-host/cacerts.jks \
                 -Djavax.net.ssl.trustStorePassword=changeit"
            )
        );
        for replaced_store in [
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "CODEX_CA_CERTIFICATE",
            "CARGO_NET_GIT_FETCH_WITH_CLI",
        ] {
            assert_eq!(
                environment_of(&plan, replaced_store),
                None,
                "{replaced_store}"
            );
        }
        assert_eq!(plan.environment.len(), plain.environment.len() + 6);
    }

    #[test]
    fn a_boot_with_a_ca_and_github_defaults_cargo_git_fetch_with_cli() {
        let plain = super::super::tests::test_workspace_plan();
        let github = ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let plan = with_trust_environment(plain.clone(), Some(&certificate()), github).unwrap();
        assert_eq!(
            environment_of(&plan, "CARGO_NET_GIT_FETCH_WITH_CLI").as_deref(),
            Some("true")
        );
        assert_eq!(plan.environment.len(), plain.environment.len() + 7);

        let without_ca = with_trust_environment(plain.clone(), None, github).unwrap();
        assert_eq!(
            environment_of(&without_ca, "CARGO_NET_GIT_FETCH_WITH_CLI"),
            None
        );

        let mut image = plain;
        image
            .environment
            .push("CARGO_NET_GIT_FETCH_WITH_CLI=false".to_owned());
        let kept = with_trust_environment(image, Some(&certificate()), github).unwrap();
        assert_eq!(
            environment_of(&kept, "CARGO_NET_GIT_FETCH_WITH_CLI").as_deref(),
            Some("false")
        );
    }

    #[test]
    fn a_boot_without_a_ca_keeps_the_plan_unchanged() {
        let plain = super::super::tests::test_workspace_plan();
        let plan = with_trust_environment(plain.clone(), None, codex()).unwrap();
        assert_eq!(plan.environment, plain.environment);
    }

    #[test]
    fn a_boot_with_a_ca_and_codex_points_codex_at_the_bundle() {
        let plain = super::super::tests::test_workspace_plan();
        let plan = with_trust_environment(plain.clone(), Some(&certificate()), codex()).unwrap();
        assert_eq!(
            environment_of(&plan, "CODEX_CA_CERTIFICATE").as_deref(),
            Some(WORKSPACE_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            environment_of(&plan, "NODE_EXTRA_CA_CERTS").as_deref(),
            Some(WORKSPACE_EGRESS_CA_PATH)
        );
        assert_eq!(
            environment_of(&plan, "SSL_CERT_DIR").as_deref(),
            Some(WORKSPACE_EGRESS_CA_DIR)
        );
        assert_eq!(
            environment_of(&plan, "REQUESTS_CA_BUNDLE").as_deref(),
            Some(WORKSPACE_TRUST_BUNDLE_PATH)
        );
        assert_eq!(plan.environment.len(), plain.environment.len() + 7);
    }

    #[test]
    fn a_boot_with_a_ca_wires_java_tool_options_and_preserves_user_overrides() {
        let plain = super::super::tests::test_workspace_plan();

        // User/image flags without trustStore are extended.
        let mut with_heap = plain.clone();
        with_heap
            .environment
            .push("JAVA_TOOL_OPTIONS=-Xmx2g".to_owned());
        let extended = with_trust_environment(
            with_heap,
            Some(&certificate()),
            ManagedCredentialClients::default(),
        )
        .unwrap();
        assert_eq!(
            environment_of(&extended, "JAVA_TOOL_OPTIONS").as_deref(),
            Some(
                "-Xmx2g -Djavax.net.ssl.trustStore=/run/codewire-host/cacerts.jks \
                 -Djavax.net.ssl.trustStorePassword=changeit"
            )
        );

        // User/image custom trustStore is preserved untouched.
        let mut with_custom = plain;
        with_custom
            .environment
            .push("JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/opt/corp.jks".to_owned());
        let kept = with_trust_environment(
            with_custom,
            Some(&certificate()),
            ManagedCredentialClients::default(),
        )
        .unwrap();
        assert_eq!(
            environment_of(&kept, "JAVA_TOOL_OPTIONS").as_deref(),
            Some("-Djavax.net.ssl.trustStore=/opt/corp.jks")
        );
    }

    /// Any intercepted boot points `SSL_CERT_DIR` at the single merged CA
    /// directory (never colon-separated, covering `openssl-probe` /
    /// `rustls-native-certs` CLIs as well as OpenSSL, Go, and host-bound
    /// secrets); an image or project value is kept.
    #[test]
    fn a_boot_with_a_ca_points_ssl_cert_dir_at_the_single_merged_directory() {
        let plain = super::super::tests::test_workspace_plan();
        let plan = with_trust_environment(
            plain.clone(),
            Some(&certificate()),
            ManagedCredentialClients::default(),
        )
        .unwrap();
        assert_eq!(
            environment_of(&plan, "SSL_CERT_DIR").as_deref(),
            Some(WORKSPACE_EGRESS_CA_DIR)
        );
        assert_eq!(environment_of(&plan, "SSL_CERT_FILE"), None);
        assert_eq!(plan.environment.len(), plain.environment.len() + 6);
        let mut image = plain;
        image
            .environment
            .push("SSL_CERT_DIR=/opt/corp-certs".to_owned());
        let plan = with_trust_environment(
            image,
            Some(&certificate()),
            ManagedCredentialClients::default(),
        )
        .unwrap();
        assert_eq!(
            environment_of(&plan, "SSL_CERT_DIR").as_deref(),
            Some("/opt/corp-certs")
        );
    }

    /// The CA directory merges the front-door CA (`<hash>.0`) with live
    /// symlinks to the image's `/etc/ssl/certs` entries (skipping
    /// subdirectories and FIFOs, always including `ca-certificates.crt`), is
    /// replaced at each publish and removed without a CA, and never follows a
    /// symlink in its place.
    #[test]
    fn the_ca_directory_merges_image_roots_with_the_front_door_ca() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("egress-ca.d");
        let image = image_with(Some(b"system-bundle\n"));
        let certs_dir = image.path().join(IMAGE_CERT_DIR_RELATIVE);
        std::fs::write(certs_dir.join("Example_Root.pem"), b"root-pem\n").unwrap();
        std::os::unix::fs::symlink("Example_Root.pem", certs_dir.join("01234567.0")).unwrap();
        std::fs::create_dir(certs_dir.join("java")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            certs_dir.join("ignored.fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();

        let certificate = certificate();
        let name = format!("{}.0", certificate.subject_hash().unwrap());
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("stale.0"), b"earlier boot").unwrap();
        publish_ca_directory(&directory, image.path(), Some(&certificate)).unwrap();

        let mut entries: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        let mut expected = vec![
            OsString::from("01234567.0"),
            OsString::from("Example_Root.pem"),
            OsString::from("ca-certificates.crt"),
            OsString::from(&name),
        ];
        expected.sort();
        assert_eq!(entries, expected);

        let file = directory.join(&name);
        assert!(std::fs::symlink_metadata(&file).unwrap().is_file());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            certificate.to_pem()
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            PUBLISHED_MODE
        );
        for linked in ["01234567.0", "Example_Root.pem", "ca-certificates.crt"] {
            assert_eq!(
                std::fs::read_link(directory.join(linked)).unwrap(),
                Path::new(IMAGE_CERT_DIR_WORKSPACE).join(linked)
            );
        }

        publish_ca_directory(&directory, image.path(), None).unwrap();
        assert!(std::fs::symlink_metadata(&directory).is_err());
        publish_ca_directory(&directory, image.path(), None).unwrap();

        let outside = temporary.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, &directory).unwrap();
        publish_ca_directory(&directory, image.path(), Some(&certificate)).unwrap();
        assert!(std::fs::symlink_metadata(&directory).unwrap().is_dir());
        assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"outside");
    }

    /// Even when the image has no `/etc/ssl/certs` (e.g. a minimal image or
    /// sidecar container), the CA directory still links `ca-certificates.crt`
    /// to `/etc/ssl/certs/ca-certificates.crt` beside `<hash>.0` so the
    /// workspace's live system bundle and post-boot `update-ca-certificates`
    /// are trusted.
    #[test]
    fn a_missing_image_cert_dir_still_links_the_live_system_bundle() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("egress-ca.d");
        let image = image_with(None);
        let certificate = certificate();
        let ca_name = format!("{}.0", certificate.subject_hash().unwrap());

        publish_ca_directory(&directory, image.path(), Some(&certificate)).unwrap();

        let mut entries: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        let mut expected = vec![
            OsString::from(&ca_name),
            OsString::from(IMAGE_TRUST_BUNDLE_FILENAME),
        ];
        expected.sort();
        assert_eq!(entries, expected);
        assert_eq!(
            std::fs::read_link(directory.join(IMAGE_TRUST_BUNDLE_FILENAME)).unwrap(),
            Path::new(IMAGE_CERT_DIR_WORKSPACE).join(IMAGE_TRUST_BUNDLE_FILENAME)
        );
    }

    /// If the image's `/etc/ssl/certs` already contains `<hash>.0` (and even
    /// `<hash>.1`), the front-door CA stays at `<hash>.0` and the colliding
    /// image entry is linked at the next free `<hash>.<n>` slot.
    #[test]
    fn a_colliding_image_hash_entry_shifts_to_the_next_free_slot() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("egress-ca.d");
        let image = image_with(Some(b"bundle\n"));
        let certs_dir = image.path().join(IMAGE_CERT_DIR_RELATIVE);
        let certificate = certificate();
        let hash = certificate.subject_hash().unwrap();
        let slot0 = format!("{hash}.0");
        let slot1 = format!("{hash}.1");
        let slot2 = format!("{hash}.2");
        std::fs::write(certs_dir.join(&slot0), b"image-ca-0").unwrap();
        std::fs::write(certs_dir.join(&slot1), b"image-ca-1").unwrap();

        publish_ca_directory(&directory, image.path(), Some(&certificate)).unwrap();

        assert_eq!(
            std::fs::read_to_string(directory.join(&slot0)).unwrap(),
            certificate.to_pem()
        );
        assert_eq!(
            std::fs::read_link(directory.join(&slot1)).unwrap(),
            Path::new(IMAGE_CERT_DIR_WORKSPACE).join(&slot1)
        );
        assert_eq!(
            std::fs::read_link(directory.join(&slot2)).unwrap(),
            Path::new(IMAGE_CERT_DIR_WORKSPACE).join(&slot0)
        );
    }

    /// A symlink in place of `etc/ssl/certs` resolves strictly inside the
    /// image root, never exposing host/guest directories, and a FIFO in its
    /// place does not block.
    #[test]
    fn an_escaping_or_fifo_image_cert_dir_is_confined_to_the_image() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("host-only.pem"), b"host").unwrap();

        let image = image_with(None);
        std::fs::create_dir_all(image.path().join("etc/ssl")).unwrap();
        std::os::unix::fs::symlink(outside.path(), image.path().join(IMAGE_CERT_DIR_RELATIVE))
            .unwrap();
        assert_eq!(
            read_image_cert_dir_entries(image.path()).unwrap(),
            Vec::<OsString>::new()
        );

        let internal = image_with(None);
        std::fs::create_dir_all(internal.path().join("etc/pki/tls/certs")).unwrap();
        std::fs::write(
            internal.path().join("etc/pki/tls/certs/ca-bundle.crt"),
            b"rhel-bundle",
        )
        .unwrap();
        std::fs::create_dir_all(internal.path().join("etc/ssl")).unwrap();
        std::os::unix::fs::symlink(
            "/etc/pki/tls/certs",
            internal.path().join(IMAGE_CERT_DIR_RELATIVE),
        )
        .unwrap();
        assert_eq!(
            read_image_cert_dir_entries(internal.path()).unwrap(),
            vec![OsString::from("ca-bundle.crt")]
        );

        let fifo_image = image_with(None);
        std::fs::create_dir_all(fifo_image.path().join("etc/ssl")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo_image.path().join(IMAGE_CERT_DIR_RELATIVE),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(read_image_cert_dir_entries(fifo_image.path()).is_err());
    }

    #[test]
    fn the_workspace_paths_are_the_published_files_under_run_codewire_host() {
        let ca_dir = TRUST_ENVIRONMENT[1].1;
        assert!(!ca_dir.contains(':'));
        for (container, workspace) in [
            (CONTAINER_EGRESS_CA_PATH, WORKSPACE_EGRESS_CA_PATH),
            (CONTAINER_TRUST_BUNDLE_PATH, WORKSPACE_TRUST_BUNDLE_PATH),
            (CONTAINER_EGRESS_CA_DIR, ca_dir),
        ] {
            assert_eq!(
                Path::new(container).file_name(),
                Path::new(workspace).file_name()
            );
            assert!(workspace.starts_with("/run/codewire-host/"));
        }
    }

    #[test]
    fn an_image_value_is_kept() {
        let mut image = super::super::tests::test_workspace_plan();
        image
            .environment
            .push("NODE_EXTRA_CA_CERTS=/opt/corp.pem".to_owned());
        image
            .environment
            .push("CODEX_CA_CERTIFICATE=/opt/corp-bundle.pem".to_owned());
        image
            .environment
            .push("REQUESTS_CA_BUNDLE=/opt/corp-requests.pem".to_owned());
        let plan = with_trust_environment(image, Some(&certificate()), codex()).unwrap();
        assert_eq!(
            environment_of(&plan, "NODE_EXTRA_CA_CERTS").as_deref(),
            Some("/opt/corp.pem")
        );
        assert_eq!(
            environment_of(&plan, "CODEX_CA_CERTIFICATE").as_deref(),
            Some("/opt/corp-bundle.pem")
        );
        assert_eq!(
            environment_of(&plan, "REQUESTS_CA_BUNDLE").as_deref(),
            Some("/opt/corp-requests.pem")
        );
    }

    #[test]
    fn the_bundle_is_the_image_roots_then_the_ca() {
        let pem = certificate().to_pem();
        let image = image_with(Some(
            b"-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----",
        ));
        let bundle = bundle(image_bundle(image.path()), &pem);
        let text = String::from_utf8(bundle).unwrap();
        assert!(text.starts_with("-----BEGIN CERTIFICATE-----\nroot\n"));
        assert!(text.ends_with(&pem));
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 2);
    }

    #[test]
    fn an_image_without_a_bundle_trusts_only_the_ca() {
        let pem = certificate().to_pem();
        let image = image_with(None);
        assert_eq!(image_bundle(image.path()), None);
        assert_eq!(bundle(image_bundle(image.path()), &pem), pem.as_bytes());
    }

    #[test]
    fn a_symlink_out_of_the_image_reads_inside_it_never_the_guest() {
        // An absolute link resolves against the image root, not PID 1's.
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, b"guest-only").unwrap();
        let image = image_with(None);
        std::fs::create_dir_all(image.path().join("etc/ssl/certs")).unwrap();
        std::os::unix::fs::symlink(&secret, image.path().join(IMAGE_TRUST_BUNDLE_RELATIVE))
            .unwrap();
        assert_eq!(read_image_bundle(image.path()).unwrap(), None);

        let relative = image_with(None);
        std::fs::create_dir_all(relative.path().join("etc/ssl/certs")).unwrap();
        std::os::unix::fs::symlink(
            "../../../../../../../../..".to_owned() + secret.to_str().unwrap(),
            relative.path().join(IMAGE_TRUST_BUNDLE_RELATIVE),
        )
        .unwrap();
        assert_eq!(read_image_bundle(relative.path()).unwrap(), None);
    }

    #[test]
    fn a_link_inside_the_image_is_followed() {
        let image = image_with(None);
        std::fs::create_dir_all(image.path().join("etc/ssl/certs")).unwrap();
        std::fs::write(image.path().join("etc/ssl/real.pem"), b"roots").unwrap();
        std::os::unix::fs::symlink(
            "/etc/ssl/real.pem",
            image.path().join(IMAGE_TRUST_BUNDLE_RELATIVE),
        )
        .unwrap();
        assert_eq!(
            read_image_bundle(image.path()).unwrap(),
            Some(b"roots".to_vec())
        );
    }

    #[test]
    fn a_fifo_in_place_of_the_bundle_is_never_opened_for_reading() {
        let image = image_with(None);
        std::fs::create_dir_all(image.path().join("etc/ssl/certs")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            image.path().join(IMAGE_TRUST_BUNDLE_RELATIVE),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // Reading a FIFO with no writer would block; this returns at once.
        assert!(read_image_bundle(image.path()).is_err());
    }

    #[test]
    fn a_directory_in_place_of_the_bundle_is_unusable() {
        let image = image_with(None);
        std::fs::create_dir_all(image.path().join(IMAGE_TRUST_BUNDLE_RELATIVE)).unwrap();
        assert_eq!(image_bundle(image.path()), None);
    }
}
