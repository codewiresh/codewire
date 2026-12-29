//! Paired unprivileged supervisor + pre-isolated VMM netns launcher spawning
//! for `cw-metal-worker` (#8109, #8574).
//!
//! Each hosted-guest VM needs two Linux network namespaces:
//! - the Pod network namespace for `__metal-hosted-supervisor` and its
//!   `__native-network-worker` (which dials allowlisted platform peers), and
//! - a fresh empty per-VM network namespace for Cloud Hypervisor (blocking
//!   Pod loopback, the worker control API, cluster IPs, and sibling VM
//!   abstract Unix sockets).
//!
//! Because Talos SELinux (`pod_t`) denies `unshare(CLONE_NEWUSER)` with
//! `EACCES` while `cw-metal-worker` holds `CAP_SYS_ADMIN` and can call
//! `unshare(CLONE_NEWNET)`, this module spawns a companion unprivileged
//! `__metal-vmm-launcher` that enters its empty netns *before* dropping all
//! capabilities to `(uid, gid)`.

use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::error::WorkerError;
use crate::vm_logs::VmLogBuffer;

/// Internal argv sentinel for the synchronous, zero-Tokio pre-isolated VMM
/// netns launcher process spawned by `cw-metal-worker`.
pub const VMM_NETNS_LAUNCHER_ARG: &str = "__metal-vmm-launcher";

/// Optional environment variable overriding the standalone lean (<1 MB)
/// zero-Tokio per-VM netns shim binary (`cw-metal-vmm-shim`).
pub const VMM_SHIM_BINARY_ENV: &str = "CW_METAL_VMM_SHIM_BINARY";

/// Default sibling binary name for the standalone lean (<1 MB) zero-Tokio
/// per-VM netns launcher shim.
pub const VMM_SHIM_BINARY_NAME: &str = "cw-metal-vmm-shim";

/// Resolve the standalone `cw-metal-vmm-shim` binary if configured via
/// [`VMM_SHIM_BINARY_ENV`] or installed alongside `current_exe`, falling back
/// to `current_exe` when the standalone binary is absent (e.g. unit test
/// binaries).
pub(crate) fn resolve_vmm_shim_binary(current_exe: &Path) -> (std::path::PathBuf, bool) {
    if let Ok(raw) = std::env::var(VMM_SHIM_BINARY_ENV) {
        let candidate = std::path::PathBuf::from(raw.trim());
        if !candidate.as_os_str().is_empty() && candidate.is_file() {
            return (candidate, true);
        }
    }
    if let Some(dir) = current_exe.parent() {
        let sibling = dir.join(VMM_SHIM_BINARY_NAME);
        if sibling.is_file() {
            return (sibling, true);
        }
    }
    (current_exe.to_path_buf(), false)
}

/// Maximum wait for the launcher to exit after its paired supervisor exits
/// (closing the launcher's control channel triggers immediate exit).
const LAUNCHER_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Paired unprivileged per-VM supervisor and its companion pre-isolated VMM
/// netns launcher process.
pub(crate) struct SupervisorChild {
    supervisor: Child,
    vmm_launcher: Child,
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
    log_buffer: Arc<VmLogBuffer>,
    _stderr_drain: Option<tokio::task::JoinHandle<()>>,
}

impl SupervisorChild {
    pub(crate) fn log_buffer(&self) -> Arc<VmLogBuffer> {
        Arc::clone(&self.log_buffer)
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.supervisor.id()
    }

    pub(crate) fn vmm_launcher_pid(&self) -> Option<u32> {
        self.vmm_launcher.id()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.supervisor.try_wait()? {
            return Ok(Some(status));
        }
        // If the companion VMM netns launcher died while the supervisor is
        // still alive, treat the standby/supervisor as unhealthy so it is
        // discarded and replaced instead of failing on claim.
        if let Some(status) = self.vmm_launcher.try_wait()? {
            return Ok(Some(status));
        }
        Ok(None)
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.supervisor.wait().await;
        reap_launcher(&mut self.vmm_launcher).await;
        status
    }

    #[cfg(test)]
    pub(crate) fn from_test_children(mut supervisor: Child, vmm_launcher: Child) -> Self {
        let stdin = supervisor.stdin.take();
        let stdout = supervisor.stdout.take();
        let log_buffer = Arc::new(VmLogBuffer::new());
        let stderr_drain = supervisor
            .stderr
            .take()
            .map(|stderr| crate::vm_logs::spawn_stderr_drain(stderr, Arc::clone(&log_buffer)));
        Self {
            supervisor,
            vmm_launcher,
            stdin,
            stdout,
            log_buffer,
            _stderr_drain: stderr_drain,
        }
    }
}

/// Entrypoint for `cw-metal-worker __metal-vmm-launcher <control_fd>`.
///
/// Invoked synchronously in `main()` before Tokio starts so the launcher runs
/// as a single-threaded, zero-runtime process inside its isolated empty netns.
pub fn run_vmm_netns_launcher_from_args() -> anyhow::Result<()> {
    let raw_fd = std::env::args()
        .nth(2)
        .ok_or_else(|| anyhow::anyhow!("missing VMM netns launcher control fd argument"))?;
    let control_fd: RawFd = raw_fd.trim().parse().map_err(|err| {
        anyhow::anyhow!("invalid VMM netns launcher control fd {raw_fd:?}: {err}")
    })?;
    codewire_local_vmm::run_vmm_netns_launcher_from_fd(control_fd)
        .map_err(|err| anyhow::anyhow!("VMM netns launcher loop failed: {err}"))
}

/// Spawn a paired unprivileged `__metal-hosted-supervisor` (in the Pod netns)
/// and its companion `__metal-vmm-launcher` (in a fresh empty per-VM netns
/// entered via `unshare(CLONE_NEWNET)` prior to dropping privileges).
pub(crate) fn spawn_unprivileged_supervisor(
    uid: u32,
    gid: u32,
    cgroup_path: Option<&Path>,
) -> Result<SupervisorChild, WorkerError> {
    let identity =
        codewire_confinement::metal_vmm::MetalVmmIdentity::new(uid, gid).map_err(|err| {
            WorkerError::Vmm(format!("invalid supervisor UID/GID {uid}:{gid}: {err}"))
        })?;
    let cgroup_procs_file = match cgroup_path {
        Some(cg_dir) => crate::cgroup::open_cgroup_procs_for_pre_exec(cg_dir)?,
        None => None,
    };
    let cgroup_procs_raw_fd = cgroup_procs_file.as_ref().map(|f| f.as_raw_fd());

    let (supervisor_fd, launcher_fd) = codewire_local_vmm::create_vmm_netns_launcher_socketpair()
        .map_err(|err| {
        WorkerError::Vmm(format!("create VMM netns launcher socketpair: {err}"))
    })?;
    let supervisor_raw_fd = supervisor_fd.as_raw_fd();
    let launcher_raw_fd = launcher_fd.as_raw_fd();

    let exe = std::env::current_exe()
        .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
    // SAFETY: `getpid` has no preconditions and cannot fail on Linux.
    let expected_parent_pid = unsafe { libc::getpid() };
    let unprivileged_netns = codewire_local_vmm::PreparedVmmNetnsIsolation::prepare();

    let (launcher_exe, is_standalone_shim) = resolve_vmm_shim_binary(&exe);
    let mut launcher_cmd = Command::new(&launcher_exe);
    if !is_standalone_shim {
        launcher_cmd.arg(VMM_NETNS_LAUNCHER_ARG);
    }
    launcher_cmd
        .arg(launcher_raw_fd.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    // SAFETY: `pre_exec` invokes only async-signal-safe syscalls on stack
    // values: `prctl`, `getppid`, cgroup `write`, `unshare(CLONE_NEWNET)`,
    // `drop_to_unprivileged_identity`, `close_range(CLOEXEC)`, and `fcntl`.
    // Because `launcher_raw_fd` was created in the parent before `Command::spawn`,
    // clearing `FD_CLOEXEC` on `launcher_raw_fd` after `close_range(CLOEXEC)`
    // inherits only that descriptor without colliding with Rust's spawn error pipe.
    unsafe {
        launcher_cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            if let Some(cg_fd) = cgroup_procs_raw_fd {
                crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                let _ = libc::close(cg_fd);
            }
            let was_root = libc::geteuid() == 0;
            if was_root && libc::unshare(libc::CLONE_NEWNET) != 0 {
                return Err(io::Error::last_os_error());
            }
            codewire_confinement::metal_vmm::drop_to_unprivileged_identity(identity)?;
            if !was_root {
                unprivileged_netns.enter_in_pre_exec()?;
            }
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(launcher_raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut vmm_launcher = launcher_cmd
        .spawn()
        .map_err(|err| WorkerError::Vmm(format!("spawn VMM netns launcher: {err}")))?;
    drop(launcher_fd);

    let mut sup_cmd = Command::new(&exe);
    sup_cmd
        .arg(crate::hosted_guest::HOSTED_SUPERVISOR_ARG)
        .env_clear()
        .env(
            codewire_local_vmm::VMM_NETNS_LAUNCHER_FD_ENV,
            supervisor_raw_fd.to_string(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: same async-signal-safe `pre_exec` invariants as above; attaches
    // the supervisor to the per-VM cgroup v2 slice before dropping privileges
    // and passes only `supervisor_raw_fd` across `exec`.
    unsafe {
        sup_cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            if let Some(cg_fd) = cgroup_procs_raw_fd {
                crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                let _ = libc::close(cg_fd);
            }
            codewire_confinement::metal_vmm::drop_to_unprivileged_identity(identity)?;
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(supervisor_raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut supervisor = match sup_cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = vmm_launcher.start_kill();
            drop(supervisor_fd);
            drop(cgroup_procs_file);
            return Err(WorkerError::Vmm(format!("spawn hosted supervisor: {err}")));
        }
    };
    drop(supervisor_fd);
    drop(cgroup_procs_file);

    let stdin = supervisor.stdin.take();
    let stdout = supervisor.stdout.take();
    let log_buffer = Arc::new(VmLogBuffer::new());
    let stderr_drain = supervisor
        .stderr
        .take()
        .map(|stderr| crate::vm_logs::spawn_stderr_drain(stderr, Arc::clone(&log_buffer)));
    Ok(SupervisorChild {
        supervisor,
        vmm_launcher,
        stdin,
        stdout,
        log_buffer,
        _stderr_drain: stderr_drain,
    })
}

pub(crate) async fn stop_supervisor_child_with_timeout(
    mut child: SupervisorChild,
    timeout: Duration,
) {
    if !matches!(child.supervisor.try_wait(), Ok(Some(_))) {
        if let Some(pid) = child.supervisor.id() {
            crate::vmm_teardown::send_sigterm_to_pid(pid);
        }
        if tokio::time::timeout(timeout, child.supervisor.wait())
            .await
            .is_err()
        {
            // Fallback to SIGKILL only after graceful SIGTERM timed out;
            // bound the final reap so a stuck process cannot hang teardown.
            let _ = child.supervisor.kill().await;
            let _ = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, child.supervisor.wait()).await;
        }
    }
    reap_launcher(&mut child.vmm_launcher).await;
}

async fn reap_launcher(launcher: &mut Child) {
    if tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, launcher.wait())
        .await
        .is_err()
    {
        // Fallback to SIGKILL with bounded reap so teardown never hangs.
        let _ = launcher.kill().await;
        let _ = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, launcher.wait()).await;
    }
}

/// Select the `claim_uid` sent to `activate_standby` and notify
/// `on_claim_uid_selected` only when a pre-booted standby's UID must be
/// adopted before tenant tokens enter the guest. Pre-handover standbys
/// (`prebooted_claim_uid == None`) receive the tenant's own `claim_uid`.
pub(crate) fn select_standby_activate_claim_uid<'a>(
    prebooted_claim_uid: Option<&'a str>,
    tenant_claim_uid: &'a str,
    has_inline_binding: bool,
    on_claim_uid_selected: Option<&crate::vmm::ClaimUidSelectedCallback>,
) -> &'a str {
    match (prebooted_claim_uid, has_inline_binding) {
        (Some(standby_uid), false) => {
            if let Some(cb) = on_claim_uid_selected {
                cb(standby_uid);
            }
            standby_uid
        }
        _ => tenant_claim_uid,
    }
}

/// Resolve the post-activation `claim_uid_override`: only a pre-booted standby
/// whose guest daemon did not complete inline binding adopts its standby UID.
pub(crate) fn finalize_standby_claim_uid_override(
    prebooted_claim_uid: Option<String>,
    inline_bound: bool,
    on_claim_uid_selected: Option<&crate::vmm::ClaimUidSelectedCallback>,
) -> Option<String> {
    if inline_bound {
        return None;
    }
    let standby_uid = prebooted_claim_uid?;
    if let Some(cb) = on_claim_uid_selected {
        cb(&standby_uid);
    }
    Some(standby_uid)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn standby_claim_uid_selection_covers_prebooted_and_pre_handover_modes() {
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec = Arc::clone(&recorded);
        let cb: crate::vmm::ClaimUidSelectedCallback = Arc::new(move |uid| {
            rec.lock().unwrap().push(uid.to_owned());
        });

        // Pre-handover standby (fallback on older initramfs): always uses tenant claim_uid.
        assert_eq!(
            select_standby_activate_claim_uid(None, "tenant-uid", false, Some(&cb)),
            "tenant-uid"
        );
        assert_eq!(
            select_standby_activate_claim_uid(None, "tenant-uid", true, Some(&cb)),
            "tenant-uid"
        );
        assert!(recorded.lock().unwrap().is_empty());
        assert_eq!(
            finalize_standby_claim_uid_override(None, false, Some(&cb)),
            None
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Pre-booted standby without inline binding: adopts standby_uid up front and on finalize.
        assert_eq!(
            select_standby_activate_claim_uid(Some("standby-uid"), "tenant-uid", false, Some(&cb)),
            "standby-uid"
        );
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), false, Some(&cb)),
            Some("standby-uid".into())
        );
        assert_eq!(
            *recorded.lock().unwrap(),
            vec!["standby-uid".to_owned(), "standby-uid".to_owned()]
        );

        // Pre-booted standby with inline binding: sends tenant_uid; keeps tenant_uid if inline_bound.
        recorded.lock().unwrap().clear();
        assert_eq!(
            select_standby_activate_claim_uid(Some("standby-uid"), "tenant-uid", true, Some(&cb)),
            "tenant-uid"
        );
        assert!(recorded.lock().unwrap().is_empty());
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), true, Some(&cb)),
            None
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Pre-booted standby with inline binding fallback (`inline_bound == false`): adopts standby_uid.
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), false, Some(&cb)),
            Some("standby-uid".into())
        );
        assert_eq!(*recorded.lock().unwrap(), vec!["standby-uid".to_owned()]);
    }

    #[tokio::test]
    async fn stop_supervisor_child_gracefully_sigterms_before_sigkill_and_bounds_hang() {
        let dir = tempfile::tempdir().expect("tempdir");
        let term_marker = dir.path().join("sup-saw-term");
        let ready_marker = dir.path().join("sup-ready");

        let supervisor = Command::new("sh")
            .arg("-c")
            .arg("trap 'echo term > \"$1\"; exit 0' TERM; touch \"$2\"; while :; do sleep 0.05; done")
            .arg("sh")
            .arg(&term_marker)
            .arg(&ready_marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn graceful supervisor");
        let vmm_launcher = Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn launcher");

        for _ in 0..50 {
            if ready_marker.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready_marker.exists(), "supervisor did not arm TERM trap");

        let child = SupervisorChild {
            supervisor,
            vmm_launcher,
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
        };
        stop_supervisor_child_with_timeout(child, Duration::from_secs(2)).await;
        assert!(
            term_marker.exists(),
            "supervisor must receive graceful SIGTERM before SIGKILL"
        );

        // Now verify a TERM-ignoring supervisor is bounded by timeout and SIGKILLed.
        let ignore_ready = dir.path().join("ignore-ready");
        let stubborn = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; touch \"$1\"; while :; do sleep 0.05; done")
            .arg("sh")
            .arg(&ignore_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn stubborn supervisor");
        let launcher2 = Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn launcher2");

        for _ in 0..50 {
            if ignore_ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            ignore_ready.exists(),
            "stubborn supervisor did not arm trap"
        );

        let started = std::time::Instant::now();
        let stubborn_child = SupervisorChild {
            supervisor: stubborn,
            vmm_launcher: launcher2,
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
        };
        stop_supervisor_child_with_timeout(stubborn_child, Duration::from_millis(200)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stubborn supervisor must fall back to SIGKILL without hanging"
        );
    }
}
