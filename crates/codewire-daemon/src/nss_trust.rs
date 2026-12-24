//! Per-user NSS trust synchronization for the hosted egress CA (#7894).
//!
//! Chromium on Linux ignores `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, and
//! `REQUESTS_CA_BUNDLE`, verifying TLS certificates against the Chrome Root
//! Store plus the user's NSS database (`$HOME/.pki/nssdb/cert9.db`, via
//! `TrustStoreNSS`). Without the Sandbox's ephemeral egress CA in that
//! database, Chromium fails TLS verification on intercepted hosts such as
//! `github.com` with `ERR_CERT_AUTHORITY_INVALID`.
//!
//! At hosted daemon startup (and after hibernate restore), this module
//! synchronizes a single managed entry (`Codewire egress CA - <sha256-prefix>`)
//! in `<home_root>/.pki/nssdb` using `certutil`:
//! - when an egress CA is active, it initializes the NSS database if absent,
//!   adds the current CA with SSL server trust (`C,,`), and removes any stale
//!   managed entries from prior boots;
//! - when no egress CA is active, it removes any stale managed entries without
//!   creating a new database or touching user-managed certificates;
//! - when `certutil` is not installed (for example in a minimal custom image
//!   without Chromium), it skips cleanly without blocking daemon startup.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

use codewire_daemon_proto::HOSTED_EGRESS_TRUST_CA_PATH;
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

use crate::config::Config;
use crate::execution::ProcessExecution;

static PENDING_SYNC: Mutex<Option<watch::Receiver<bool>>> = Mutex::new(None);

const CERTUTIL: &str = "certutil";
const NSSDB_RELATIVE: &str = ".pki/nssdb";
const NICKNAME_PREFIX: &str = "Codewire egress CA";
const PEM_BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const MAX_CA_PEM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncOutcome {
    Installed,
    Unchanged,
    Removed,
    SkippedNoCertutil,
    SkippedNoHome,
}

/// Synchronize `<home_root>/.pki/nssdb` for a hosted Sandbox daemon startup.
///
/// Trusted hosts (`config.host.is_some()`) and local VM `runc` daemons
/// (`ProcessExecution::Runc`) are skipped so this never mutates a host user's
/// NSS store. Errors are logged and never block daemon startup.
#[allow(dead_code)]
pub(crate) fn sync_for_config(config: &Config) {
    let Some((home_root, ca_path)) = sync_inputs_for_config(config) else {
        return;
    };
    sync_hosted_nss_trust(&home_root, ca_path.as_deref());
}

/// Schedule `<home_root>/.pki/nssdb` synchronization on Tokio's blocking pool
/// so spawning `certutil` never sits on the daemon readiness critical path.
///
/// System roots, `HOSTED_EGRESS_TRUST_BUNDLE_PATH`, `SSL_CERT_DIR`,
/// `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, and Java `cacerts` are already
/// synchronously active before readiness, so TLS interception stays fail-closed
/// even if a client connects immediately. Callers that launch Chromium (such as
/// `StartBrowser`) call [`wait_for_pending_sync`] before spawning the browser.
pub(crate) fn spawn_for_config(config: &Config) {
    let Some((home_root, ca_path)) = sync_inputs_for_config(config) else {
        return;
    };
    spawn_sync_with(home_root, ca_path, PathBuf::from(CERTUTIL));
}

fn sync_inputs_for_config(config: &Config) -> Option<(PathBuf, Option<PathBuf>)> {
    if config.host.is_some() || matches!(config.process_execution, ProcessExecution::Runc(_)) {
        return None;
    }
    let ca_path = config
        .interception
        .as_ref()
        .is_some_and(codewire_access::Interception::hosted_ca_installed)
        .then(|| PathBuf::from(HOSTED_EGRESS_TRUST_CA_PATH));
    Some((config.home_root.clone(), ca_path))
}

fn spawn_sync_with(home_root: PathBuf, ca_path: Option<PathBuf>, certutil: PathBuf) {
    let (tx, rx) = watch::channel(false);
    {
        let mut guard = PENDING_SYNC.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some(rx);
    }
    tokio::task::spawn_blocking(move || {
        log_sync_outcome(
            &home_root,
            sync_nss_db(&home_root, ca_path.as_deref(), &certutil),
        );
        let _ = tx.send(true);
    });
}

/// Wait for any in-flight deferred NSS trust synchronization started by
/// [`spawn_for_config`] to finish. Returns immediately if no sync is pending
/// or if it already completed.
pub(crate) async fn wait_for_pending_sync() {
    let rx = {
        let guard = PENDING_SYNC.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    };
    let Some(mut rx) = rx else {
        return;
    };
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Synchronize `<home_root>/.pki/nssdb` with `ca_path` (or remove stale managed
/// entries when `ca_path` is `None`). Errors are logged and never fatal.
pub fn sync_hosted_nss_trust(home_root: &Path, ca_path: Option<&Path>) {
    log_sync_outcome(
        home_root,
        sync_nss_db(home_root, ca_path, Path::new(CERTUTIL)),
    );
}

fn log_sync_outcome(home_root: &Path, result: io::Result<SyncOutcome>) {
    match result {
        Ok(SyncOutcome::Installed) => {
            tracing::info!(
                nssdb = %home_root.join(NSSDB_RELATIVE).display(),
                "installed hosted egress CA in user NSS database"
            );
        }
        Ok(SyncOutcome::Removed) => {
            tracing::info!(
                nssdb = %home_root.join(NSSDB_RELATIVE).display(),
                "removed stale hosted egress CA from user NSS database"
            );
        }
        Ok(SyncOutcome::Unchanged) => {}
        Ok(SyncOutcome::SkippedNoCertutil) => {
            tracing::debug!("certutil not found; skipping user NSS database egress CA sync");
        }
        Ok(SyncOutcome::SkippedNoHome) => {
            tracing::debug!(
                home = %home_root.display(),
                "home directory absent; skipping user NSS database egress CA sync"
            );
        }
        Err(error) => {
            tracing::warn!(
                nssdb = %home_root.join(NSSDB_RELATIVE).display(),
                %error,
                "failed to synchronize hosted egress CA in user NSS database"
            );
        }
    }
}

fn sync_nss_db(
    home_root: &Path,
    ca_path: Option<&Path>,
    certutil: &Path,
) -> io::Result<SyncOutcome> {
    if !home_root.is_dir() {
        return Ok(SyncOutcome::SkippedNoHome);
    }

    let nssdb = home_root.join(NSSDB_RELATIVE);
    let cert9 = nssdb.join("cert9.db");
    let database = format!("sql:{}", nssdb.display());

    let active_ca = match ca_path {
        Some(path) => read_ca_nickname(path)?,
        None => None,
    };

    match active_ca {
        Some((ca_file, target_nickname)) => {
            if !cert9.is_file() {
                let existed = nssdb.exists();
                fs::create_dir_all(&nssdb)?;
                let _ = fs::set_permissions(&nssdb, fs::Permissions::from_mode(0o700));
                if !run_certutil(certutil, &["-N", "-d", &database, "--empty-password"])? {
                    if !existed {
                        let _ = fs::remove_dir(&nssdb);
                    }
                    return Ok(SyncOutcome::SkippedNoCertutil);
                }
            }
            let Some(listing) = output_certutil(certutil, &["-L", "-d", &database])? else {
                return Ok(SyncOutcome::SkippedNoCertutil);
            };
            let existing = managed_nicknames(&listing);
            let mut changed = false;
            if !existing.iter().any(|name| name == &target_nickname) {
                let Some(()) = run_certutil_with_input(
                    certutil,
                    &["-A", "-d", &database, "-n", &target_nickname, "-t", "C,,"],
                    &ca_file,
                )?
                else {
                    return Ok(SyncOutcome::SkippedNoCertutil);
                };
                changed = true;
            }
            for stale in existing.iter().filter(|name| *name != &target_nickname) {
                if !run_certutil(certutil, &["-D", "-d", &database, "-n", stale])? {
                    return Ok(SyncOutcome::SkippedNoCertutil);
                }
                changed = true;
            }
            Ok(if changed {
                SyncOutcome::Installed
            } else {
                SyncOutcome::Unchanged
            })
        }
        None => {
            if !cert9.is_file() {
                return Ok(SyncOutcome::Unchanged);
            }
            let Some(listing) = output_certutil(certutil, &["-L", "-d", &database])? else {
                return Ok(SyncOutcome::SkippedNoCertutil);
            };
            let stale = managed_nicknames(&listing);
            if stale.is_empty() {
                return Ok(SyncOutcome::Unchanged);
            }
            for name in &stale {
                if !run_certutil(certutil, &["-D", "-d", &database, "-n", name])? {
                    return Ok(SyncOutcome::SkippedNoCertutil);
                }
            }
            Ok(SyncOutcome::Removed)
        }
    }
}

fn read_ca_nickname(ca_path: &Path) -> io::Result<Option<(PathBuf, String)>> {
    let bytes = match fs::read(ca_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if bytes.len() > MAX_CA_PEM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "egress CA file exceeds size bound",
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    if !text.contains(PEM_BEGIN_MARKER) {
        return Ok(None);
    }
    let digest = Sha256::digest(text.trim().as_bytes());
    let mut short_hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(short_hex, "{byte:02X}");
    }
    Ok(Some((
        ca_path.to_path_buf(),
        format!("{NICKNAME_PREFIX} - {short_hex}"),
    )))
}

fn managed_nicknames(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter(|line| line.starts_with(NICKNAME_PREFIX))
        .filter_map(|line| {
            line.trim_end()
                .rsplit_once(char::is_whitespace)
                .map(|(name, _)| name.trim_end().to_owned())
        })
        .collect()
}

fn run_certutil(certutil: &Path, args: &[&str]) -> io::Result<bool> {
    Ok(output_certutil(certutil, args)?.is_some())
}

fn run_certutil_with_input(certutil: &Path, args: &[&str], input: &Path) -> io::Result<Option<()>> {
    let mut command = Command::new(certutil);
    command.args(args).arg("-i").arg(input);
    run_command(&mut command).map(|opt| opt.map(|_| ()))
}

fn output_certutil(certutil: &Path, args: &[&str]) -> io::Result<Option<String>> {
    let mut command = Command::new(certutil);
    command.args(args);
    run_command(&mut command)
}

fn run_command(command: &mut Command) -> io::Result<Option<String>> {
    let output = match command.output() {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "certutil exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the fake `certutil` directly from the source tree so tests work
    /// when `/tmp` is mounted `noexec` (as on CI guests and this workstation).
    fn fake_certutil() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/nss_trust/fake-certutil.sh")
    }

    #[test]
    fn installs_is_idempotent_rotates_and_removes_while_preserving_user_certs() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let certutil = fake_certutil();

        let ca1 = temp.path().join("ca1.pem");
        fs::write(
            &ca1,
            "-----BEGIN CERTIFICATE-----\nMIIB_CA_ONE\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let ca2 = temp.path().join("ca2.pem");
        fs::write(
            &ca2,
            "-----BEGIN CERTIFICATE-----\nMIIB_CA_TWO\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        // 1. First install initializes ~/.pki/nssdb and adds CA1.
        assert_eq!(
            sync_nss_db(&home, Some(&ca1), &certutil).unwrap(),
            SyncOutcome::Installed
        );
        let nssdb = home.join(NSSDB_RELATIVE);
        assert!(nssdb.join("cert9.db").is_file());
        let (_, nick1) = read_ca_nickname(&ca1).unwrap().unwrap();
        let index_after_first = fs::read_to_string(nssdb.join("entries.txt")).unwrap();
        assert!(index_after_first.contains(&nick1));
        assert!(index_after_first.contains("C,,"));

        // Seed a user-managed cert that must never be removed.
        let mut with_user = index_after_first;
        with_user.push_str("Corp Internal Root                                           C,,\n");
        fs::write(nssdb.join("entries.txt"), with_user).unwrap();

        // 2. Re-running with the same CA is a no-op.
        assert_eq!(
            sync_nss_db(&home, Some(&ca1), &certutil).unwrap(),
            SyncOutcome::Unchanged
        );

        // 3. Rotating to CA2 installs CA2 and removes CA1, preserving user cert.
        assert_eq!(
            sync_nss_db(&home, Some(&ca2), &certutil).unwrap(),
            SyncOutcome::Installed
        );
        let (_, nick2) = read_ca_nickname(&ca2).unwrap().unwrap();
        assert_ne!(nick1, nick2);
        let index_after_rotate = fs::read_to_string(nssdb.join("entries.txt")).unwrap();
        assert!(!index_after_rotate.contains(&nick1));
        assert!(index_after_rotate.contains(&nick2));
        assert!(index_after_rotate.contains("Corp Internal Root"));

        // 4. Booting without interception (None or comment-only CA) removes CA2
        //    and preserves the user cert.
        let no_ca = temp.path().join("no-ca.pem");
        fs::write(&no_ca, "# This Sandbox's egress is not intercepted.\n").unwrap();
        assert_eq!(
            sync_nss_db(&home, Some(&no_ca), &certutil).unwrap(),
            SyncOutcome::Removed
        );
        let index_after_remove = fs::read_to_string(nssdb.join("entries.txt")).unwrap();
        assert!(!index_after_remove.contains(NICKNAME_PREFIX));
        assert!(index_after_remove.contains("Corp Internal Root"));

        // 5. Removing again when already clean is a no-op.
        assert_eq!(
            sync_nss_db(&home, None, &certutil).unwrap(),
            SyncOutcome::Unchanged
        );
    }

    #[test]
    fn skips_cleanly_when_certutil_is_missing_or_unintercepted_without_nssdb() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let ca = temp.path().join("ca.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nMIIB_CA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        // Missing certutil does not fail.
        let missing = temp.path().join("no-such-certutil");
        assert_eq!(
            sync_nss_db(&home, Some(&ca), &missing).unwrap(),
            SyncOutcome::SkippedNoCertutil
        );

        // Unintercepted boot with no existing nssdb does not create one.
        let certutil = fake_certutil();
        assert_eq!(
            sync_nss_db(&home, None, &certutil).unwrap(),
            SyncOutcome::Unchanged
        );
        assert!(!home.join(NSSDB_RELATIVE).exists());
    }

    #[test]
    fn skips_when_home_directory_is_absent() {
        let temp = tempfile::tempdir().unwrap();
        let missing_home = temp.path().join("no-home");
        let certutil = fake_certutil();
        assert_eq!(
            sync_nss_db(&missing_home, None, &certutil).unwrap(),
            SyncOutcome::SkippedNoHome
        );
    }

    #[tokio::test]
    async fn deferred_spawn_sync_completes_before_wait_returns() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let ca = temp.path().join("ca.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nMIIB_DEFERRED_CA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        spawn_sync_with(home.clone(), Some(ca.clone()), fake_certutil());
        wait_for_pending_sync().await;

        let nssdb = home.join(NSSDB_RELATIVE);
        assert!(nssdb.join("cert9.db").is_file());
        let (_, nick) = read_ca_nickname(&ca).unwrap().unwrap();
        let entries = fs::read_to_string(nssdb.join("entries.txt")).unwrap();
        assert!(entries.contains(&nick));
    }
}
