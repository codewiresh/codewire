//! Clean Cloud Hypervisor teardown sequence for `cw-metal-worker` (#8109).
//!
//! On Linux 6.18, killing Cloud Hypervisor with `SIGKILL` leaves its KVM VM
//! and vCPU file descriptors to `exit_files()` -> `delayed_fput`, which drains
//! ~77 debugfs inodes/VM single-threaded at ~14.4 VMs/s. Normal destroy and
//! stop paths therefore request `PUT /api/v1/vm.shutdown` followed by
//! `PUT /api/v1/vmm.shutdown`, then escalate to graceful `SIGTERM` with a
//! bounded timeout before falling back to `SIGKILL` so KVM fds close cleanly in
//! userspace while teardown can never hang.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::Child;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc};

use crate::ch_api;
use crate::control_manifest::VmControlManifest;
use crate::error::WorkerError;

/// Summary of orphaned directories removed (and adopted/live directories
/// preserved) by [`scrub_orphaned_runtime_dirs_excluding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupScrubReport {
    pub removed_runtime_entries: usize,
    pub preserved_runtime_entries: usize,
    pub removed_vm_entries: usize,
    pub preserved_vm_entries: usize,
    pub removed_trash_entries: usize,
    pub removed_netns_entries: usize,
    pub preserved_netns_entries: usize,
}

/// Live or adopted VM directories excluded from startup orphan scrubbing so
/// running VMs surviving a `cw-metal-worker` restart are never deleted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupScrubExclusions {
    /// Entry basenames under `<state_root>/r/` owned by live/adopted VMs.
    pub runtime_dir_names: BTreeSet<String>,
    /// VM IDs under `<state_root>/vms/` owned by live/adopted/retained VMs.
    pub vm_ids: BTreeSet<String>,
    /// Entry basenames under `<state_root>/netns/` owned by live/adopted VMs.
    pub netns_names: BTreeSet<String>,
}

impl StartupScrubExclusions {
    /// Build startup scrub exclusions from persisted worker-only control
    /// manifests under `<state_root>/control/vms/`.
    pub fn from_control_manifests(manifests: &[VmControlManifest], state_root: &Path) -> Self {
        let mut exclusions = Self::default();
        let runtime_root = state_root.join("r");
        let netns_root = state_root.join("netns");
        for manifest in manifests {
            if manifest.retains_vm_state_dir() {
                exclusions.vm_ids.insert(manifest.vm_id.clone());
            }
            if manifest.is_live() {
                exclusions
                    .netns_names
                    .insert(format!("cw-vm-{}", manifest.vm_id));
                if let Some(netns_path) = manifest.netns_path.as_deref() {
                    if let Ok(rel) = netns_path.strip_prefix(&netns_root)
                        && let Some(Component::Normal(first)) = rel.components().next()
                        && let Some(name) = first.to_str()
                    {
                        exclusions.netns_names.insert(name.to_owned());
                    } else if let Some(name) = netns_path.file_name().and_then(|s| s.to_str()) {
                        exclusions.netns_names.insert(name.to_owned());
                    }
                }
                if let Some(dir_name) = manifest
                    .runtime_dir_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    exclusions.runtime_dir_names.insert(dir_name.to_owned());
                }
                for path in [
                    manifest.ch_api_socket.as_deref(),
                    manifest.vsock_socket.as_deref(),
                    manifest.disk_path.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if let Ok(rel) = path.strip_prefix(&runtime_root)
                        && let Some(Component::Normal(first)) = rel.components().next()
                        && let Some(name) = first.to_str()
                    {
                        exclusions.runtime_dir_names.insert(name.to_owned());
                    }
                }
            }
        }
        exclusions
    }
}

/// Atomically move a VM's `engine_root` into `<state_root>/trash/<uuid>` on
/// the same filesystem so no subsequent VM on the same UID slot can observe
/// leftover `state.raw` or `workspace.raw` files while recursive deletion runs
/// asynchronously.
///
/// Returns `Ok(None)` when `engine_root` is already absent (`NotFound`),
/// `Ok(Some(trash_dir))` when moved, or `Err` if the rename failed (callers
/// must quarantine the UID slot on error).
pub fn move_engine_root_to_trash(
    state_root: &Path,
    engine_root: &Path,
) -> std::io::Result<Option<PathBuf>> {
    match std::fs::symlink_metadata(engine_root) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    }

    let trash_root = state_root.join("trash");
    std::fs::create_dir_all(&trash_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&trash_root, std::fs::Permissions::from_mode(0o700));
    }

    let trash_dir = trash_root.join(uuid::Uuid::new_v4().to_string());
    match std::fs::rename(engine_root, &trash_dir) {
        Ok(()) => Ok(Some(trash_dir)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn scrub_dir_entries_excluding(
    dir: &Path,
    excluded_names: &BTreeSet<String>,
) -> std::io::Result<(usize, usize)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => return Err(err),
    };
    let mut removed = 0usize;
    let mut preserved = 0usize;
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && excluded_names.contains(name)
        {
            preserved += 1;
            continue;
        }
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if meta.file_type().is_dir() {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        removed += 1;
    }
    Ok((removed, preserved))
}

fn scrub_netns_entries_excluding(
    dir: &Path,
    excluded_names: &BTreeSet<String>,
) -> std::io::Result<(usize, usize)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => return Err(err),
    };
    let mut removed = 0usize;
    let mut preserved = 0usize;
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && excluded_names.contains(name)
        {
            preserved += 1;
            continue;
        }
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if meta.file_type().is_dir() {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        } else {
            // Detach any bind-mounted Linux network namespace before unlinking.
            crate::netns::unmount_and_remove_netns_path(&path)?;
        }
        removed += 1;
    }
    Ok((removed, preserved))
}

/// Scrub all orphaned per-VM runtime directories under `<state_root>/r/`,
/// orphaned VM state directories under `<state_root>/vms/`, orphaned netns
/// bind-mounts under `<state_root>/netns/`, and unfinished async-delete
/// directories under `<state_root>/trash/` on worker startup.
pub fn scrub_orphaned_runtime_dirs(state_root: &Path) -> std::io::Result<StartupScrubReport> {
    scrub_orphaned_runtime_dirs_excluding(state_root, &StartupScrubExclusions::default())
}

/// Scrub orphaned directories under `<state_root>/r/`, `<state_root>/vms/`,
/// `<state_root>/netns/`, and `<state_root>/trash/` while preserving every
/// entry owned by an adopted/live VM listed in `exclusions`.
///
/// Worker-owned sibling trees (`control/`, `runtime-cache/`, `golden/`,
/// `oci-images/`, `volumes/`) are never modified.
pub fn scrub_orphaned_runtime_dirs_excluding(
    state_root: &Path,
    exclusions: &StartupScrubExclusions,
) -> std::io::Result<StartupScrubReport> {
    let (removed_runtime_entries, preserved_runtime_entries) =
        scrub_dir_entries_excluding(&state_root.join("r"), &exclusions.runtime_dir_names)?;
    let (removed_vm_entries, preserved_vm_entries) =
        scrub_dir_entries_excluding(&state_root.join("vms"), &exclusions.vm_ids)?;
    let (removed_trash_entries, _) =
        scrub_dir_entries_excluding(&state_root.join("trash"), &BTreeSet::new())?;
    let (removed_netns_entries, preserved_netns_entries) =
        scrub_netns_entries_excluding(&state_root.join("netns"), &exclusions.netns_names)?;
    if removed_runtime_entries > 0
        || preserved_runtime_entries > 0
        || removed_vm_entries > 0
        || preserved_vm_entries > 0
        || removed_trash_entries > 0
        || removed_netns_entries > 0
        || preserved_netns_entries > 0
    {
        tracing::info!(
            state_root = %state_root.display(),
            removed_runtime_entries,
            preserved_runtime_entries,
            removed_vm_entries,
            preserved_vm_entries,
            removed_trash_entries,
            removed_netns_entries,
            preserved_netns_entries,
            "scrubbed orphaned runtime, vm, netns, and trash entries on worker startup"
        );
    }
    Ok(StartupScrubReport {
        removed_runtime_entries,
        preserved_runtime_entries,
        removed_vm_entries,
        preserved_vm_entries,
        removed_trash_entries,
        removed_netns_entries,
        preserved_netns_entries,
    })
}

/// Bounded per-call timeout for `PUT /api/v1/vm.shutdown` and
/// `PUT /api/v1/vmm.shutdown` during teardown.
pub(crate) const CH_SHUTDOWN_API_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded wait for Cloud Hypervisor to exit after API shutdown before
/// escalating to `SIGTERM`.
const CH_API_EXIT_WAIT: Duration = Duration::from_secs(2);

/// Bounded wait for Cloud Hypervisor to exit after graceful `SIGTERM` before
/// falling back to `SIGKILL`.
const CH_SIGTERM_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded wait to reap the child after `SIGKILL`.
const CH_SIGKILL_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Polling interval while waiting for a `std::process::Child` to exit.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Bounded timeouts controlling each stage of clean Cloud Hypervisor teardown.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CleanTeardownTimeouts {
    pub api_call: Duration,
    pub api_exit_wait: Duration,
    pub sigterm_wait: Duration,
    pub sigkill_reap_wait: Duration,
    pub poll_interval: Duration,
}

impl Default for CleanTeardownTimeouts {
    fn default() -> Self {
        Self {
            api_call: CH_SHUTDOWN_API_TIMEOUT,
            api_exit_wait: CH_API_EXIT_WAIT,
            sigterm_wait: CH_SIGTERM_TIMEOUT,
            sigkill_reap_wait: CH_SIGKILL_REAP_TIMEOUT,
            poll_interval: POLL_INTERVAL,
        }
    }
}

/// Terminal outcome of [`teardown_ch_child`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TeardownOutcome {
    /// Process had already exited or exited cleanly after `vm.shutdown` +
    /// `vmm.shutdown`.
    ExitedAfterApiShutdown,
    /// Process exited cleanly after graceful `SIGTERM`.
    ExitedAfterSigterm,
    /// Process ignored API shutdown and `SIGTERM`; terminated with `SIGKILL`.
    KilledWithSigkill,
    /// Process could not be reaped within the bounded `SIGKILL` window (or
    /// `SIGKILL` failed, e.g. `EPERM` without `CAP_KILL`).
    TimedOutAfterSigkill,
}

/// Request a clean Cloud Hypervisor VM + VMM shutdown over its API socket:
/// `PUT /api/v1/vm.shutdown` (closes KVM VM/vCPU fds synchronously in
/// userspace) followed by `PUT /api/v1/vmm.shutdown` (exits the VMM process).
///
/// If `vm.shutdown` cannot connect or times out (socket already gone or
/// wedged), `vmm.shutdown` is skipped so teardown does not pay two timeouts.
pub(crate) async fn shutdown_ch_api_cleanly(api_socket: &Path, call_timeout: Duration) {
    let vm_res = ch_api::vm_shutdown_with_timeout(api_socket, call_timeout).await;
    if should_follow_with_vmm_shutdown(&vm_res) {
        // Best-effort VMM exit: the process may exit before sending a reply or
        // already be tearing down after `vm.shutdown`.
        let _ = ch_api::vmm_shutdown_with_timeout(api_socket, call_timeout).await;
    }
}

fn should_follow_with_vmm_shutdown(vm_shutdown_result: &Result<(), WorkerError>) -> bool {
    match vm_shutdown_result {
        Ok(()) => true,
        // If Cloud Hypervisor answered with an HTTP status (e.g. 400 when the
        // VM is already shut down), the API server is still responsive and
        // `vmm.shutdown` will exit the VMM cleanly.
        Err(WorkerError::Vmm(msg)) => msg.contains(" returned HTTP "),
        Err(_) => false,
    }
}

/// Cleanly tear down a direct Cloud Hypervisor child process:
/// 1. `PUT /api/v1/vm.shutdown` + `PUT /api/v1/vmm.shutdown` + bounded wait.
/// 2. Graceful `SIGTERM` + bounded wait.
/// 3. Fallback `SIGKILL` + bounded reap (fail-closed, never hangs).
pub(crate) async fn teardown_ch_child(
    api_socket: &Path,
    child: &mut Child,
    timeouts: CleanTeardownTimeouts,
) -> TeardownOutcome {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return TeardownOutcome::ExitedAfterApiShutdown;
    }

    shutdown_ch_api_cleanly(api_socket, timeouts.api_call).await;
    if wait_child_exited(child, timeouts.api_exit_wait, timeouts.poll_interval).await {
        return TeardownOutcome::ExitedAfterApiShutdown;
    }

    send_sigterm_to_pid(child.id());
    if wait_child_exited(child, timeouts.sigterm_wait, timeouts.poll_interval).await {
        return TeardownOutcome::ExitedAfterSigterm;
    }

    // Fallback to SIGKILL only after API shutdown and SIGTERM both timed out;
    // never block if `kill()` fails (e.g. `EPERM` without `CAP_KILL`).
    if child.kill().is_ok()
        && wait_child_exited(child, timeouts.sigkill_reap_wait, timeouts.poll_interval).await
    {
        return TeardownOutcome::KilledWithSigkill;
    }
    TeardownOutcome::TimedOutAfterSigkill
}

async fn wait_child_exited(child: &mut Child, timeout: Duration, poll_interval: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let interval = poll_interval.max(Duration::from_millis(1));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => {
                tokio::time::sleep(interval).await;
            }
            _ => return false,
        }
    }
}

/// Send `SIGTERM` to a direct child PID on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn send_sigterm_to_pid(pid: u32) {
    if let Ok(raw_pid) = libc::pid_t::try_from(pid)
        && raw_pid > 0
    {
        // SAFETY: `raw_pid` is a strictly positive PID belonging to our direct
        // child process; `libc::kill` is safe for any positive `pid_t`.
        let _ = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn send_sigterm_to_pid(_pid: u32) {}

/// Parse the process state character (field 3) from a Linux `/proc/<pid>/stat`
/// line, handling process names (`comm`) containing spaces or parentheses.
#[cfg(all(feature = "hosted-guest", any(target_os = "linux", test)))]
pub(crate) fn parse_proc_stat_state(stat: &str) -> Option<char> {
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm.split_whitespace().next()?.chars().next()
}

/// Return `true` only when Linux `/proc/<pid>/stat` proves `pid` has already
/// exited (`ENOENT`) or is a zombie/dead process (`Z`, `X`, `x`).
///
/// Fails closed to `false` on any unexpected read/permission error so live VMs
/// are never misclassified as exited.
#[cfg(all(feature = "hosted-guest", target_os = "linux"))]
pub(crate) fn is_pid_exited_or_zombie(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => {
            parse_proc_stat_state(&stat).is_some_and(|state| matches!(state, 'Z' | 'X' | 'x'))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg(all(feature = "hosted-guest", not(target_os = "linux")))]
pub(crate) fn is_pid_exited_or_zombie(_pid: u32) -> bool {
    false
}

type TeardownFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Default capacity of the bounded background VM teardown queue (#8841).
pub const DEFAULT_ASYNC_TEARDOWN_CAPACITY: usize = 256;

/// Bounded lock-free background reap queue for VM teardown work (`close(vm_fd)`,
/// supervisor stop, cgroup/netns/directory/LV removal) so teardown never stalls
/// create/burst paths or warm-pool refill (#8841).
pub struct AsyncTeardownQueue {
    capacity: usize,
    tx: Mutex<Option<mpsc::Sender<TeardownFuture>>>,
    enqueued: Arc<AtomicU64>,
    completed: Arc<AtomicU64>,
    drain_notify: Arc<Notify>,
}

impl AsyncTeardownQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tx: Mutex::new(None),
            enqueued: Arc::new(AtomicU64::new(0)),
            completed: Arc::new(AtomicU64::new(0)),
            drain_notify: Arc::new(Notify::new()),
        }
    }

    fn ensure_sender(&self) -> mpsc::Sender<TeardownFuture> {
        let mut guard = self.tx.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tx) = guard.as_ref()
            && !tx.is_closed()
        {
            return tx.clone();
        }
        let (tx, mut rx) = mpsc::channel::<TeardownFuture>(self.capacity);
        let completed_worker = Arc::clone(&self.completed);
        let notify_worker = Arc::clone(&self.drain_notify);
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let done = Arc::clone(&completed_worker);
                let notify = Arc::clone(&notify_worker);
                tokio::spawn(async move {
                    job.await;
                    done.fetch_add(1, Ordering::AcqRel);
                    notify.notify_waiters();
                });
            }
        });
        *guard = Some(tx.clone());
        tx
    }

    /// Enqueue an async teardown job without blocking the caller or holding any
    /// shard lock. Falls back to a detached `tokio::spawn` if the bounded
    /// channel is saturated so teardown is never dropped.
    pub fn enqueue<F>(&self, job: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.enqueued.fetch_add(1, Ordering::AcqRel);
        let boxed: TeardownFuture = Box::pin(job);
        let tx = self.ensure_sender();
        if let Err(err) = tx.try_send(boxed) {
            let job = err.into_inner();
            let completed = Arc::clone(&self.completed);
            let notify = Arc::clone(&self.drain_notify);
            tokio::spawn(async move {
                job.await;
                completed.fetch_add(1, Ordering::AcqRel);
                notify.notify_waiters();
            });
        }
    }

    /// Enqueue a best-effort recursive directory removal on Tokio's blocking
    /// pool so disk cleanup never blocks async worker threads.
    pub fn enqueue_dir_remove(&self, path: PathBuf) {
        self.enqueue(async move {
            let _ = tokio::task::spawn_blocking(move || {
                // Best-effort background cleanup of disposable VM directory.
                let _ = std::fs::remove_dir_all(&path);
            })
            .await;
        });
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.enqueued.load(Ordering::Acquire),
            self.completed.load(Ordering::Acquire),
        )
    }

    pub fn in_flight(&self) -> u64 {
        let (enq, done) = self.stats();
        enq.saturating_sub(done)
    }

    /// Wait until all currently enqueued background teardown jobs have
    /// completed (used for graceful shutdown and deterministic leak tests).
    pub async fn drain(&self) {
        let target = self.enqueued.load(Ordering::Acquire);
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            // Register this waiter BEFORE checking `completed` so a
            // concurrent `notify_waiters()` can never be lost.
            notified.as_mut().enable();
            if self.completed.load(Ordering::Acquire) >= target {
                return;
            }
            notified.await;
        }
    }
}

/// Enqueue a best-effort background teardown job onto a detached Tokio task
/// without holding any caller lock or stalling create/burst paths (#8841).
#[cfg(feature = "hosted-guest")]
pub(crate) fn spawn_background_teardown<F>(job: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(job);
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixListener;

    use super::*;

    fn fast_timeouts() -> CleanTeardownTimeouts {
        CleanTeardownTimeouts {
            api_call: Duration::from_millis(150),
            api_exit_wait: Duration::from_millis(400),
            sigterm_wait: Duration::from_millis(400),
            sigkill_reap_wait: Duration::from_secs(2),
            poll_interval: Duration::from_millis(10),
        }
    }

    async fn wait_for_path(path: &Path, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if path.exists() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn api_shutdown_calls_vm_shutdown_then_vmm_shutdown_and_exits_without_signals() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind ch.sock");

        // Block on stdin EOF instead of a polling sleep loop so closing the
        // pipe wakes the child immediately even under CI CPU contention.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("IFS= read -r _ || true; exit 0")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let mut child_stdin = child.stdin.take();

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0_u8; 1024];
                let n = stream.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                seen_srv.lock().unwrap().push(first_line.clone());
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .expect("write");
                if first_line.starts_with("PUT /api/v1/vmm.shutdown ") {
                    drop(child_stdin.take());
                }
            }
        });

        let timeouts = CleanTeardownTimeouts {
            api_call: Duration::from_secs(2),
            api_exit_wait: Duration::from_secs(2),
            ..fast_timeouts()
        };
        let outcome = teardown_ch_child(&sock_path, &mut child, timeouts).await;
        server.await.expect("server");

        assert_eq!(outcome, TeardownOutcome::ExitedAfterApiShutdown);
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[0].starts_with("PUT /api/v1/vm.shutdown "),
            "expected vm.shutdown first, got {requests:?}"
        );
        assert!(
            requests[1].starts_with("PUT /api/v1/vmm.shutdown "),
            "expected vmm.shutdown second, got {requests:?}"
        );
    }

    #[tokio::test]
    async fn api_shutdown_still_calls_vmm_shutdown_when_vm_shutdown_returns_http_400() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind ch.sock");

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0_u8; 1024];
                let n = stream.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                seen_srv.lock().unwrap().push(first_line);
                if idx == 0 {
                    stream
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\n\r\nVM not created",
                        )
                        .await
                        .expect("write 400");
                } else {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .expect("write 204");
                }
            }
        });

        shutdown_ch_api_cleanly(&sock_path, Duration::from_secs(2)).await;
        server.await.expect("server");

        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("PUT /api/v1/vm.shutdown "));
        assert!(requests[1].starts_with("PUT /api/v1/vmm.shutdown "));
    }

    #[tokio::test]
    async fn teardown_escalates_to_sigterm_when_api_socket_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_sock = dir.path().join("missing-ch.sock");
        let term_marker = dir.path().join("saw-sigterm");
        let ready_marker = dir.path().join("ready");

        // POSIX `sh` defers trap delivery while a foreground external command
        // runs; waiting on a background `sleep` makes `wait` interruptible so
        // `SIGTERM` runs the trap immediately without waiting for `sleep`.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(
                "trap 'kill \"$pid\" 2>/dev/null; echo term > \"$1\"; exit 0' TERM; \
                 sleep 60 & pid=$!; : > \"$2\"; wait \"$pid\"",
            )
            .arg("sh")
            .arg(&term_marker)
            .arg(&ready_marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");

        assert!(
            wait_for_path(&ready_marker, Duration::from_secs(5)).await,
            "child did not install TERM trap"
        );

        let timeouts = CleanTeardownTimeouts {
            sigterm_wait: Duration::from_secs(2),
            ..fast_timeouts()
        };
        let outcome = teardown_ch_child(&missing_sock, &mut child, timeouts).await;
        assert_eq!(outcome, TeardownOutcome::ExitedAfterSigterm);
        assert!(
            term_marker.exists(),
            "expected graceful SIGTERM before any SIGKILL"
        );
    }

    #[tokio::test]
    async fn teardown_bounds_hung_api_socket_and_falls_back_to_sigkill_when_sigterm_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("hung-ch.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind hung socket");
        let ready_marker = dir.path().join("ready");

        // Accept and hold connections open without replying so `vm.shutdown`
        // hits its bounded timeout; verify `vmm.shutdown` is skipped.
        let accepts = Arc::new(Mutex::new(0usize));
        let accepts_srv = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                *accepts_srv.lock().unwrap() += 1;
                held.push(stream);
            }
        });

        // Child ignores SIGTERM and blocks in `read` (no child `sleep`
        // processes to orphan on `SIGKILL`) so teardown must escalate to
        // SIGKILL within the bounded timeout.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; : > \"$1\"; IFS= read -r _")
            .arg("sh")
            .arg(&ready_marker)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let _child_stdin = child.stdin.take();

        assert!(
            wait_for_path(&ready_marker, Duration::from_secs(5)).await,
            "child did not install TERM ignore"
        );

        let started = Instant::now();
        let outcome = teardown_ch_child(&sock_path, &mut child, fast_timeouts()).await;
        let elapsed = started.elapsed();
        server.abort();

        assert_eq!(outcome, TeardownOutcome::KilledWithSigkill);
        assert_eq!(
            *accepts.lock().unwrap(),
            1,
            "vmm.shutdown should be skipped after vm.shutdown times out"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "teardown must stay bounded on hung socket + TERM-ignoring child, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn teardown_returns_immediately_when_child_already_exited() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_sock = dir.path().join("missing.sock");
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn exited child");
        let _ = child.wait().expect("wait");

        let started = Instant::now();
        let outcome = teardown_ch_child(&missing_sock, &mut child, fast_timeouts()).await;
        assert_eq!(outcome, TeardownOutcome::ExitedAfterApiShutdown);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "already-exited child should return promptly without waiting on teardown timeouts"
        );
    }

    #[tokio::test]
    async fn async_teardown_queue_reaps_dirs_and_jobs_off_caller_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim-vm");
        std::fs::create_dir_all(victim.join("nested")).expect("mkdir");
        std::fs::write(victim.join("nested/state.raw"), b"disposable").expect("write");

        let queue = AsyncTeardownQueue::new(DEFAULT_ASYNC_TEARDOWN_CAPACITY);
        queue.enqueue_dir_remove(victim.clone());
        let done_flag = Arc::new(AtomicU64::new(0));
        let flag_clone = Arc::clone(&done_flag);
        queue.enqueue(async move {
            flag_clone.store(1, Ordering::Release);
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let (enqueued, completed) = queue.stats();
            if enqueued == 2 && completed == 2 && !victim.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!victim.exists(), "queued directory must be removed");
        assert_eq!(done_flag.load(Ordering::Acquire), 1);
        assert_eq!(queue.stats(), (2, 2));
        assert_eq!(queue.in_flight(), 0);
    }

    #[tokio::test]
    async fn async_teardown_queue_drains_all_jobs_even_when_channel_saturated() {
        let queue = AsyncTeardownQueue::new(1);
        let counter = Arc::new(AtomicU64::new(0));
        for _ in 0..16 {
            let c = Arc::clone(&counter);
            queue.enqueue(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                c.fetch_add(1, Ordering::AcqRel);
            });
        }
        queue.drain().await;
        assert_eq!(counter.load(Ordering::Acquire), 16);
        assert_eq!(queue.stats(), (16, 16));
        assert_eq!(queue.in_flight(), 0);
    }

    #[cfg(feature = "hosted-guest")]
    #[test]
    fn parse_proc_stat_state_handles_comm_with_spaces_and_parens() {
        assert_eq!(
            parse_proc_stat_state("1234 (cloud-hypervisor) S 1 1234 1234 0 -1"),
            Some('S')
        );
        assert_eq!(
            parse_proc_stat_state("5678 (ch (vmm) worker) Z 1 5678 5678 0 -1"),
            Some('Z')
        );
        assert_eq!(parse_proc_stat_state("9999 (vmm) X 1 9999"), Some('X'));
        assert_eq!(parse_proc_stat_state("malformed"), None);
    }

    #[test]
    fn move_engine_root_to_trash_renames_atomically_and_handles_not_found_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();

        // Missing engine_root is a clean no-op.
        let missing = state_root.join("r/0-deadbeef");
        assert_eq!(
            move_engine_root_to_trash(state_root, &missing).unwrap(),
            None
        );

        // Existing engine_root is moved atomically into <state_root>/trash/<uuid>.
        let engine_root = state_root.join("r/0-a1b2c3d4");
        std::fs::create_dir_all(engine_root.join("state")).unwrap();
        std::fs::write(engine_root.join("state/state.raw"), b"tenant-a-data").unwrap();
        let trashed = move_engine_root_to_trash(state_root, &engine_root)
            .unwrap()
            .expect("existing engine_root must be moved to trash");
        assert!(
            !engine_root.exists(),
            "original engine_root must no longer exist after atomic rename"
        );
        assert!(trashed.starts_with(state_root.join("trash")));
        assert_eq!(
            std::fs::read(trashed.join("state/state.raw")).unwrap(),
            b"tenant-a-data"
        );

        // Non-NotFound rename failure (e.g. trash path is a regular file) returns Err
        // so callers quarantine the UID slot.
        let blocked_state_root = dir.path().join("blocked");
        let blocked_engine_root = blocked_state_root.join("r/1-cafebabe");
        std::fs::create_dir_all(&blocked_engine_root).unwrap();
        std::fs::write(blocked_state_root.join("trash"), b"not-a-dir").unwrap();
        let err = move_engine_root_to_trash(&blocked_state_root, &blocked_engine_root)
            .expect_err("rename failure must propagate so caller quarantines uid_slot");
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(blocked_engine_root.exists());
    }

    #[test]
    fn startup_scrub_removes_orphaned_runtime_and_trash_dirs_preserving_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();

        // Missing r/ and trash/ is a clean no-op.
        assert_eq!(
            scrub_orphaned_runtime_dirs(state_root).unwrap(),
            StartupScrubReport::default()
        );

        // Populate orphaned runtime dirs, orphaned trash dirs, and sibling state dirs.
        let orphan_std = state_root.join("r/0-11223344");
        let orphan_conf = state_root.join("r/1-55667788");
        let orphan_legacy = state_root.join("r/2");
        let orphan_trash = state_root.join("trash/old-uuid-1");
        let golden = state_root.join("golden/key-1");
        let oci = state_root.join("oci-images/img-1");

        std::fs::create_dir_all(orphan_std.join("state")).unwrap();
        std::fs::write(orphan_std.join("state/state.raw"), b"orphan-std").unwrap();
        std::fs::create_dir_all(orphan_conf.join("state")).unwrap();
        std::fs::write(
            orphan_conf.join("state/confidential-workspace.raw"),
            b"orphan-conf",
        )
        .unwrap();
        std::fs::create_dir_all(&orphan_legacy).unwrap();
        std::fs::create_dir_all(&orphan_trash).unwrap();
        std::fs::write(orphan_trash.join("leftover"), b"trash").unwrap();
        std::fs::create_dir_all(&golden).unwrap();
        std::fs::write(golden.join("manifest.json"), b"{}").unwrap();
        std::fs::create_dir_all(&oci).unwrap();
        std::fs::write(oci.join("image.raw"), b"oci").unwrap();

        let report = scrub_orphaned_runtime_dirs(state_root).unwrap();
        assert_eq!(report.removed_runtime_entries, 3);
        assert_eq!(report.removed_trash_entries, 1);
        assert_eq!(std::fs::read_dir(state_root.join("r")).unwrap().count(), 0);
        assert_eq!(
            std::fs::read_dir(state_root.join("trash")).unwrap().count(),
            0
        );
        // Sibling directories must be untouched.
        assert!(golden.join("manifest.json").is_file());
        assert!(oci.join("image.raw").is_file());
    }

    #[test]
    fn startup_scrub_removes_orphaned_netns_entries_and_preserves_live_ones() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path();
        let netns_root = state_root.join("netns");
        std::fs::create_dir_all(&netns_root).unwrap();

        let orphan_a = netns_root.join("cw-vm-orphan-a");
        let orphan_b = netns_root.join("cw-vm-orphan-b");
        let live = netns_root.join("cw-vm-live-1");
        std::fs::write(&orphan_a, b"").unwrap();
        std::fs::write(&orphan_b, b"").unwrap();
        std::fs::write(&live, b"").unwrap();

        let mut exclusions = StartupScrubExclusions::default();
        exclusions.netns_names.insert("cw-vm-live-1".to_owned());

        let report = scrub_orphaned_runtime_dirs_excluding(state_root, &exclusions).unwrap();
        assert_eq!(report.removed_netns_entries, 2);
        assert_eq!(report.preserved_netns_entries, 1);
        assert!(!orphan_a.exists(), "orphaned netns entry must be removed");
        assert!(!orphan_b.exists(), "orphaned netns entry must be removed");
        assert!(live.exists(), "live excluded netns entry must be preserved");
    }
}
