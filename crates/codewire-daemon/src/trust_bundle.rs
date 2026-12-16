//! Dynamic trust-bundle synchronization for post-boot `update-ca-certificates`
//! (#7611).
//!
//! Python `requests` (and libraries built on it) defaults to `certifi.where()`
//! and ignores `SSL_CERT_DIR`, so Codewire defaults `REQUESTS_CA_BUNDLE` to the
//! published trust bundle (`ca-certificates.crt`, the system roots followed by
//! the front-door CA). When a user adds or removes a CA inside a Sandbox or
//! local VM via `update-ca-certificates`, this module atomically rebuilds the
//! published bundle from `etc/ssl/certs/ca-certificates.crt` (resolved strictly
//! inside the workload root via `openat2`) plus the published front-door CA.
//!
//! Refreshes run both synchronously before each process launch and via a
//! zero-idle-CPU Linux `inotify` watch on `etc/ssl/certs`. On read-only trust
//! mounts (such as rootless `gvisor` Pods where `update-ca-certificates` cannot
//! mutate `/etc/ssl/certs`), refreshes no-op cleanly.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use codewire_daemon_proto::{
    HOSTED_EGRESS_TRUST_BUNDLE_PATH, HOSTED_EGRESS_TRUST_CA_PATH,
    HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH,
};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, fchmod, fstat, fsync, open, openat, openat2,
    renameat, unlinkat,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;

use crate::config::Config;
use crate::execution::ProcessExecution;

/// Relative path to the system CA bundle inside a workload root.
const SYSTEM_TRUST_BUNDLE_RELATIVE: &str = "etc/ssl/certs/ca-certificates.crt";
/// Relative directory watched by `inotify` for `update-ca-certificates` writes.
const SYSTEM_CERTS_DIR_RELATIVE: &str = "etc/ssl/certs";
/// Backing CA path for local VMs and non-systemd `standard` Sandboxes.
const LOCAL_CONTAINER_CA_PATH: &str = "/run/codewire/container/egress-ca.pem";
/// Backing merged bundle path bind-mounted read-only at `/run/codewire-host/ca-certificates.crt`.
const LOCAL_CONTAINER_BUNDLE_PATH: &str = "/run/codewire/container/ca-certificates.crt";
/// Backing JKS truststore path bind-mounted read-only at `/run/codewire-host/cacerts.jks`.
const LOCAL_CONTAINER_JAVA_CACERTS_PATH: &str = "/run/codewire/container/cacerts.jks";

const MAX_SYSTEM_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CA_PEM_BYTES: u64 = 64 * 1024;
const PUBLISHED_MODE: u32 = 0o444;

const RESOLVE_IN_ROOT: ResolveFlags = ResolveFlags::IN_ROOT
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

static NEXT_TEMP_NONCE: AtomicU64 = AtomicU64::new(0);
static GLOBAL_SYNCER: OnceLock<TrustBundleSyncer> = OnceLock::new();

/// Paths identifying a workload's system trust root and published egress bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrustBundleTarget {
    pub(crate) system_root: PathBuf,
    pub(crate) ca_path: PathBuf,
    pub(crate) bundle_path: PathBuf,
    pub(crate) cacerts_path: PathBuf,
}

impl TrustBundleTarget {
    /// Resolve the dynamic trust-bundle target for `config`, if this daemon
    /// serves an intercepted placement with a published front-door bundle.
    pub(crate) fn for_config(config: &Config) -> Option<Self> {
        if config
            .interception
            .as_ref()
            .is_some_and(codewire_access::Interception::hosted_ca_installed)
        {
            return Some(Self {
                system_root: PathBuf::from("/"),
                ca_path: PathBuf::from(HOSTED_EGRESS_TRUST_CA_PATH),
                bundle_path: PathBuf::from(HOSTED_EGRESS_TRUST_BUNDLE_PATH),
                cacerts_path: PathBuf::from(HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH),
            });
        }
        if let ProcessExecution::Runc(runc) = &config.process_execution {
            return Some(Self {
                system_root: runc.workload_root.clone(),
                ca_path: PathBuf::from(LOCAL_CONTAINER_CA_PATH),
                bundle_path: PathBuf::from(LOCAL_CONTAINER_BUNDLE_PATH),
                cacerts_path: PathBuf::from(LOCAL_CONTAINER_JAVA_CACERTS_PATH),
            });
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BundleFingerprint {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
}

/// Process-local tracker that avoids rewriting the published bundle unless the
/// workload's system bundle changed since boot or the previous sync.
#[derive(Default)]
pub(crate) struct TrustBundleSyncer {
    last_seen: Mutex<HashMap<PathBuf, BundleFingerprint>>,
}

impl TrustBundleSyncer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Atomically refresh `target.bundle_path` when
    /// `<system_root>/etc/ssl/certs/ca-certificates.crt` has changed since the
    /// bundle was published or last synced. Returns `Ok(true)` when rewritten.
    pub(crate) fn refresh_if_stale(&self, target: &TrustBundleTarget) -> io::Result<bool> {
        let Some(bundle_meta) = regular_file_metadata_nofollow(&target.bundle_path)? else {
            return Ok(false);
        };
        let Some((system_fd, fingerprint)) = open_system_bundle_path(&target.system_root)? else {
            return Ok(false);
        };
        let bundle_mtime = (bundle_meta.mtime(), bundle_meta.mtime_nsec());
        let system_mtime = (fingerprint.mtime_sec, fingerprint.mtime_nsec);
        {
            let mut seen = self
                .last_seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match seen.get(&target.bundle_path).copied() {
                Some(previous) if previous == fingerprint => return Ok(false),
                None if system_mtime <= bundle_mtime => {
                    seen.insert(target.bundle_path.clone(), fingerprint);
                    return Ok(false);
                }
                _ => {}
            }
        }

        let Some(ca_pem) = read_ca_pem(&target.ca_path)? else {
            return Ok(false);
        };
        let system_bytes = read_bounded_from_path_fd(&system_fd, MAX_SYSTEM_BUNDLE_BYTES)?;
        let merged = merge_bundle(&system_bytes, &ca_pem);

        match write_bundle_atomic(&target.bundle_path, &merged) {
            Ok(()) => {
                if let Ok(jks) = crate::java_trust::build_jks_from_pem(&merged) {
                    if let Err(error) = write_bundle_atomic(&target.cacerts_path, &jks) {
                        tracing::warn!(
                            path = %target.cacerts_path.display(),
                            %error,
                            "failed to refresh Java cacerts truststore after system CA update"
                        );
                    } else if target.cacerts_path
                        == Path::new(HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH)
                    {
                        crate::java_trust::sync_hosted_system_cacerts(&target.cacerts_path);
                    }
                }
                self.record_seen(&target.bundle_path, fingerprint);
                Ok(true)
            }
            Err(error) if is_readonly_or_denied(&error) => {
                // On rootless gVisor Pods `/codewire/run/egress-trust` is a
                // read-only mount; record the fingerprint so launches do not
                // retry writes repeatedly.
                self.record_seen(&target.bundle_path, fingerprint);
                tracing::debug!(
                    path = %target.bundle_path.display(),
                    %error,
                    "skipping trust bundle refresh on read-only mount"
                );
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn record_seen(&self, bundle_path: &Path, fingerprint: BundleFingerprint) {
        self.last_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(bundle_path.to_path_buf(), fingerprint);
    }
}

/// Synchronously refresh the published trust bundle for `config` if the
/// workload's system CA bundle changed after boot.
pub(crate) fn refresh_for_config(config: &Config) {
    let Some(target) = TrustBundleTarget::for_config(config) else {
        return;
    };
    refresh_global(&target);
}

fn refresh_global(target: &TrustBundleTarget) {
    let syncer = GLOBAL_SYNCER.get_or_init(TrustBundleSyncer::new);
    if let Err(error) = syncer.refresh_if_stale(target) {
        tracing::warn!(
            path = %target.bundle_path.display(),
            %error,
            "failed to refresh egress trust bundle after system CA update"
        );
    }
}

/// Watch `<system_root>/etc/ssl/certs` with Linux `inotify` and refresh
/// `target.bundle_path` whenever `update-ca-certificates` updates the system
/// bundle, exiting cleanly when `shutdown` becomes `true`.
pub(crate) async fn watch_target(target: TrustBundleTarget, shutdown: watch::Receiver<bool>) {
    watch_target_with(target, shutdown, refresh_global).await;
}

async fn watch_target_with<F>(
    target: TrustBundleTarget,
    mut shutdown: watch::Receiver<bool>,
    mut on_change: F,
) where
    F: FnMut(&TrustBundleTarget),
{
    let certs_dir = target.system_root.join(SYSTEM_CERTS_DIR_RELATIVE);
    let watch_fd = match InotifyWatch::new(&certs_dir) {
        Ok(watch) => watch,
        Err(error) => {
            tracing::debug!(
                dir = %certs_dir.display(),
                %error,
                "inotify watch unavailable for system CA directory; falling back to launch-time refresh"
            );
            return;
        }
    };
    // SAFETY: `watch_fd.fd` is a freshly created, non-blocking `OwnedFd`
    // owned exclusively by this `AsyncFd`, so the descriptor stays open and
    // unshared for the entire lifetime of the registration.
    let async_fd = match unsafe { AsyncFd::register(watch_fd.fd) } {
        Ok(fd) => fd,
        Err(error) => {
            tracing::debug!(%error, "registering system CA inotify fd failed");
            return;
        }
    };
    // Catch any update that happened between startup and watch registration.
    on_change(&target);
    let mut buffer = [0u8; 4096];
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            ready = async_fd.readable() => {
                let mut guard = match ready {
                    Ok(guard) => guard,
                    Err(error) => {
                        tracing::debug!(%error, "system CA inotify wait ended");
                        break;
                    }
                };
                match drain_inotify(async_fd.get_ref(), &mut buffer) {
                    Ok(true) => on_change(&target),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::debug!(%error, "reading system CA inotify events failed");
                        break;
                    }
                }
                guard.clear_ready();
            }
        }
    }
}

struct InotifyWatch {
    fd: OwnedFd,
}

impl InotifyWatch {
    fn new(directory: &Path) -> io::Result<Self> {
        let path_cstr = CString::new(directory.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL")
        })?;
        // SAFETY: `inotify_init1` takes only bitflags and returns a new owned
        // file descriptor or -1 with `errno` set.
        let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is a valid, newly created file descriptor owned by us.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mask = libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_CREATE | libc::IN_DELETE;
        // SAFETY: `fd` is an open inotify descriptor and `path_cstr` is a valid
        // NUL-terminated path string.
        let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path_cstr.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }
}

fn drain_inotify(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<bool> {
    let mut saw_event = false;
    loop {
        // SAFETY: `fd` is a valid non-blocking inotify descriptor and `buffer`
        // is writable for `buffer.len()` bytes.
        let read = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast::<libc::c_void>(),
                buffer.len(),
            )
        };
        if read > 0 {
            saw_event = true;
            continue;
        }
        if read == 0 {
            return Ok(saw_event);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(saw_event);
        }
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

fn regular_file_metadata_nofollow(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(Some(meta)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn open_system_bundle_path(system_root: &Path) -> io::Result<Option<(OwnedFd, BundleFingerprint)>> {
    let root = match File::open(system_root) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let path_fd = match openat2(
        &root,
        SYSTEM_TRUST_BUNDLE_RELATIVE,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_IN_ROOT,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::XDEV | rustix::io::Errno::LOOP) => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let stat = fstat(&path_fd)?;
    let size = u64::try_from(stat.st_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative system bundle size"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || size > MAX_SYSTEM_BUNDLE_BYTES
    {
        return Ok(None);
    }
    let fingerprint = BundleFingerprint {
        dev: stat.st_dev,
        ino: stat.st_ino,
        mtime_sec: stat.st_mtime,
        mtime_nsec: i64::try_from(stat.st_mtime_nsec).unwrap_or(0),
        size,
    };
    Ok(Some((path_fd, fingerprint)))
}

fn read_bounded_from_path_fd(path_fd: &OwnedFd, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = File::open(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_ca_pem(ca_path: &Path) -> io::Result<Option<String>> {
    let Some(meta) = regular_file_metadata_nofollow(ca_path)? else {
        return Ok(None);
    };
    if meta.len() > MAX_CA_PEM_BYTES {
        return Ok(None);
    }
    let fd = open(
        ca_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut text = String::new();
    File::from(fd)
        .take(MAX_CA_PEM_BYTES)
        .read_to_string(&mut text)?;
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Ok(None);
    }
    Ok(Some(text))
}

fn merge_bundle(system_bytes: &[u8], ca_pem: &str) -> Vec<u8> {
    let mut merged = Vec::with_capacity(system_bytes.len() + ca_pem.len() + 1);
    merged.extend_from_slice(system_bytes);
    if !merged.is_empty() && !merged.ends_with(b"\n") {
        merged.push(b'\n');
    }
    merged.extend_from_slice(ca_pem.as_bytes());
    merged
}

fn write_bundle_atomic(bundle_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = bundle_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bundle path has no parent"))?;
    let file_name = bundle_path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "bundle path has no file name")
    })?;
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let nonce = NEXT_TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(
        ".{}.refresh-{}-{nonce}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let temp_fd = openat(
        &dir_fd,
        &temp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(PUBLISHED_MODE),
    )?;
    let write_result = (|| -> io::Result<()> {
        let mut file = File::from(temp_fd);
        file.write_all(bytes)?;
        file.flush()?;
        fchmod(&file, Mode::from_raw_mode(PUBLISHED_MODE))?;
        fsync(&file)?;
        renameat(&dir_fd, &temp_name, &dir_fd, file_name)?;
        fsync(&dir_fd)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        // Best-effort cleanup of the unpublished temporary file on failure.
        let _ = unlinkat(&dir_fd, &temp_name, AtFlags::empty());
        return Err(error);
    }
    Ok(())
}

fn is_readonly_or_denied(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || error.raw_os_error() == Some(libc::EROFS)
        || error.raw_os_error() == Some(libc::EACCES)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, SystemTime};

    use filetime::{FileTime, set_file_mtime};

    use super::*;

    const TEST_CA_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nFRONTDOORCA\n-----END CERTIFICATE-----\n";
    const INITIAL_SYSTEM_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nSYSTEMROOT\n-----END CERTIFICATE-----\n";
    const ADDED_USER_CA_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nUSERADDEDCA\n-----END CERTIFICATE-----\n";

    struct Fixture {
        _root: tempfile::TempDir,
        system_bundle: PathBuf,
        trust_dir: PathBuf,
        target: TrustBundleTarget,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let system_root = root.path().join("rootfs");
            let certs_dir = system_root.join(SYSTEM_CERTS_DIR_RELATIVE);
            fs::create_dir_all(&certs_dir).unwrap();
            let system_bundle = certs_dir.join("ca-certificates.crt");
            fs::write(&system_bundle, INITIAL_SYSTEM_PEM).unwrap();
            // Simulate an image system bundle older than the boot-time published bundle.
            let past = FileTime::from_system_time(SystemTime::now() - Duration::from_secs(60));
            set_file_mtime(&system_bundle, past).unwrap();

            let trust_dir = root.path().join("egress-trust");
            fs::create_dir_all(&trust_dir).unwrap();
            let ca_path = trust_dir.join("ca.pem");
            let bundle_path = trust_dir.join("ca-certificates.crt");
            let cacerts_path = trust_dir.join("cacerts.jks");
            fs::write(&ca_path, TEST_CA_PEM).unwrap();
            fs::write(
                &bundle_path,
                merge_bundle(INITIAL_SYSTEM_PEM.as_bytes(), TEST_CA_PEM),
            )
            .unwrap();
            let target = TrustBundleTarget {
                system_root,
                ca_path,
                bundle_path,
                cacerts_path,
            };
            Self {
                _root: root,
                system_bundle,
                trust_dir,
                target,
            }
        }
    }

    #[test]
    fn unchanged_system_bundle_does_not_rewrite() {
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
    }

    #[test]
    fn post_boot_update_ca_certificates_addition_and_removal_sync_into_bundle() {
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());

        // Simulate `sudo update-ca-certificates` atomically replacing the system bundle with a user CA added.
        let updated = format!("{INITIAL_SYSTEM_PEM}{ADDED_USER_CA_PEM}");
        let staged = fixture.system_bundle.with_extension("crt.new");
        fs::write(&staged, &updated).unwrap();
        fs::rename(&staged, &fixture.system_bundle).unwrap();

        assert!(syncer.refresh_if_stale(&fixture.target).unwrap());
        let text = fs::read_to_string(&fixture.target.bundle_path).unwrap();
        assert!(text.contains("SYSTEMROOT"));
        assert!(text.contains("USERADDEDCA"));
        assert!(text.ends_with(TEST_CA_PEM));
        assert_eq!(
            fs::metadata(&fixture.target.bundle_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            PUBLISHED_MODE
        );
        // Second call without further changes is a no-op.
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());

        // Simulate `sudo update-ca-certificates --fresh` removing the user CA.
        let staged = fixture.system_bundle.with_extension("crt.removed");
        fs::write(&staged, INITIAL_SYSTEM_PEM).unwrap();
        fs::rename(&staged, &fixture.system_bundle).unwrap();
        assert!(syncer.refresh_if_stale(&fixture.target).unwrap());
        let text = fs::read_to_string(&fixture.target.bundle_path).unwrap();
        assert!(text.contains("SYSTEMROOT"));
        assert!(!text.contains("USERADDEDCA"));
        assert!(text.ends_with(TEST_CA_PEM));
    }

    #[test]
    fn system_bundle_newer_before_first_check_refreshes_immediately() {
        let fixture = Fixture::new();
        let updated = format!("{INITIAL_SYSTEM_PEM}{ADDED_USER_CA_PEM}");
        fs::write(&fixture.system_bundle, &updated).unwrap();
        let future = FileTime::from_system_time(SystemTime::now() + Duration::from_secs(10));
        set_file_mtime(&fixture.system_bundle, future).unwrap();

        let syncer = TrustBundleSyncer::new();
        assert!(syncer.refresh_if_stale(&fixture.target).unwrap());
        let text = fs::read_to_string(&fixture.target.bundle_path).unwrap();
        assert!(text.contains("USERADDEDCA"));
        assert!(text.ends_with(TEST_CA_PEM));
    }

    #[test]
    fn symlink_escape_from_workload_root_is_refused() {
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        let outside = fixture._root.path().join("outside-secret");
        fs::write(&outside, "SECRET_HOST_DATA\n").unwrap();
        fs::remove_file(&fixture.system_bundle).unwrap();
        std::os::unix::fs::symlink(&outside, &fixture.system_bundle).unwrap();

        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
        let text = fs::read_to_string(&fixture.target.bundle_path).unwrap();
        assert!(!text.contains("SECRET_HOST_DATA"));
    }

    #[test]
    fn fifo_in_place_of_system_bundle_never_blocks() {
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        fs::remove_file(&fixture.system_bundle).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fixture.system_bundle,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
    }

    #[test]
    fn symlink_at_bundle_path_is_never_followed() {
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        let outside = fixture._root.path().join("keep");
        fs::write(&outside, "untouched").unwrap();
        fs::remove_file(&fixture.target.bundle_path).unwrap();
        std::os::unix::fs::symlink(&outside, &fixture.target.bundle_path).unwrap();

        let future = FileTime::from_system_time(SystemTime::now() + Duration::from_secs(10));
        set_file_mtime(&fixture.system_bundle, future).unwrap();

        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
    }

    #[test]
    fn comment_only_ca_file_does_not_rewrite_bundle() {
        let fixture = Fixture::new();
        fs::write(&fixture.target.ca_path, "# no egress CA\n").unwrap();
        let future = FileTime::from_system_time(SystemTime::now() + Duration::from_secs(10));
        set_file_mtime(&fixture.system_bundle, future).unwrap();

        let syncer = TrustBundleSyncer::new();
        assert!(!syncer.refresh_if_stale(&fixture.target).unwrap());
    }

    #[test]
    fn readonly_trust_directory_degrades_cleanly() {
        // Root ignores directory mode bits, so only assert permission failure
        // when running unprivileged.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let fixture = Fixture::new();
        let syncer = TrustBundleSyncer::new();
        let updated = format!("{INITIAL_SYSTEM_PEM}{ADDED_USER_CA_PEM}");
        fs::write(&fixture.system_bundle, &updated).unwrap();
        let future = FileTime::from_system_time(SystemTime::now() + Duration::from_secs(10));
        set_file_mtime(&fixture.system_bundle, future).unwrap();

        fs::set_permissions(&fixture.trust_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let result = syncer.refresh_if_stale(&fixture.target);
        fs::set_permissions(&fixture.trust_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn inotify_watcher_refreshes_bundle_on_system_update() {
        let fixture = Fixture::new();
        let syncer = std::sync::Arc::new(TrustBundleSyncer::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let watcher_syncer = std::sync::Arc::clone(&syncer);
        let watcher_target = fixture.target.clone();
        let handle = tokio::spawn(async move {
            watch_target_with(watcher_target, shutdown_rx, move |target| {
                let _ = watcher_syncer.refresh_if_stale(target);
            })
            .await;
        });

        // Give the watcher a brief moment to register its inotify watch.
        tokio::time::sleep(Duration::from_millis(25)).await;

        let updated = format!("{INITIAL_SYSTEM_PEM}{ADDED_USER_CA_PEM}");
        let staged = fixture.system_bundle.with_extension("crt.watch");
        fs::write(&staged, &updated).unwrap();
        fs::rename(&staged, &fixture.system_bundle).unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let text = fs::read_to_string(&fixture.target.bundle_path).unwrap();
            if text.contains("USERADDEDCA") && text.ends_with(TEST_CA_PEM) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "inotify watcher did not refresh trust bundle in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }
}
