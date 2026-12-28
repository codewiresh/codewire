//! Guest-side setup and handoff for systemd workspace containers on the
//! `standard` runtime profile and local VMs (`docs/dev/SYSTEMD-WORKSPACE.md`,
//! #5638, #6880).
//!
//! Guest init stays the VM's PID 1 and mounts a private cgroup v2 hierarchy
//! alongside `runc`'s cgroup v1 hierarchy. Before any workspace code executes,
//! guest init moves the container's PID 1 into the delegated `workspace`
//! cgroup v2 subtree; container PID 1 enters a new cgroup namespace, mounts
//! `cgroup2` at `/sys/fs/cgroup`, enforces the workspace capability bounds
//! (`WORKLOAD_ROOT_CAPABILITIES_MASK`), masks `codewire-daemon.service` and
//! `docker.service`, places guest-init-spawned children into
//! `/sys/fs/cgroup/init.scope`, and finally `exec`s `/sbin/init`.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, symlink};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};

use crate::hosted_control::HostedWorkspaceInit;
use crate::workspace_plan::WorkspacePlan;

use super::{
    CGROUP2_MOUNT_PATH, CGROUP2_WORKSPACE_PATH, LINUX_CAPABILITY_VERSION_3, LinuxCapabilityData,
    LinuxCapabilityHeader, WORKSPACE_READY_FD, create_dir, ensure_workspace_start_active, mount_fs,
};

/// Resolved workspace init mode for a local VM (`!seed.hosted()`).
static LOCAL_WORKSPACE_INIT: OnceLock<HostedWorkspaceInit> = OnceLock::new();
/// Resolved workspace init mode for a hosted `standard` Pod (`seed.hosted()`),
/// settling `HostedWorkspaceInit::Auto` once the lower root is mounted.
static RESOLVED_HOSTED_INIT: OnceLock<HostedWorkspaceInit> = OnceLock::new();
/// Whether a hosted systemd boot expects the workspace user's systemd manager
/// bus (`/run/user/<uid>/bus`) to appear before reporting ready.
static HOSTED_EXPECT_USER_MANAGER: OnceLock<bool> = OnceLock::new();

/// OCI image label that opts a custom image with `/sbin/init` + `systemd` into
/// systemd mode under `CODEWIRE_WORKSPACE_INIT=auto`.
pub(crate) const SYSTEMD_INIT_OCI_LABEL: &str = "sh.codewire.init";

/// Root-owned marker in guest PID 1's private `/run/codewire` tmpfs telling
/// the separate `run_daemon` process that this local VM booted systemd as
/// workspace container PID 1.
const LOCAL_SYSTEMD_MARKER_PATH: &str = "/run/codewire/systemd-workspace";

/// How long guest init waits for a local VM's workspace user manager bus
/// (`/run/user/<uid>/bus`) to appear after `/sbin/init` starts.
const LOCAL_USER_MANAGER_READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether this boot runs systemd as workspace container PID 1, either on a
/// hosted `standard` Pod or on a local VM.
pub(super) fn active() -> bool {
    hosted_systemd_active() || LOCAL_WORKSPACE_INIT.get() == Some(&HostedWorkspaceInit::Systemd)
}

/// Whether a hosted `standard` boot runs systemd as workspace container PID 1.
pub(super) fn hosted_systemd_active() -> bool {
    match RESOLVED_HOSTED_INIT.get() {
        Some(mode) => *mode == HostedWorkspaceInit::Systemd,
        None => super::hosted::configured_workspace_init() == Some(HostedWorkspaceInit::Systemd),
    }
}

/// Whether a hosted systemd boot expects `/run/user/<uid>/bus` before ready.
pub(super) fn hosted_user_manager_expected() -> bool {
    HOSTED_EXPECT_USER_MANAGER
        .get()
        .copied()
        .unwrap_or_else(hosted_systemd_active)
}

/// Whether hosted guest readiness (`daemon-started`) must block on
/// `/run/user/<uid>/bus`. Pre-booted standbys and golden snapshot captures
/// wait so the warm/captured state already has `user@<uid>.service` running;
/// hosted ColdBoot reports ready as soon as `cw-daemon` writes its ready
/// marker while `systemd` finishes bringing up the user manager in parallel.
pub(super) const fn should_wait_for_user_manager_before_ready(
    user_manager_expected: bool,
    is_prebooted_standby: bool,
) -> bool {
    user_manager_expected && is_prebooted_standby
}

/// Whether `root` (the verified read-only OCI image lower root) carries
/// `/sbin/init` and the `systemd` binary.
fn has_systemd_binaries(root: &Path) -> bool {
    let has_init = root.join("sbin/init").symlink_metadata().is_ok();
    let has_systemd = root.join("lib/systemd/systemd").symlink_metadata().is_ok()
        || root
            .join("usr/lib/systemd/systemd")
            .symlink_metadata()
            .is_ok();
    has_init && has_systemd
}

/// Whether `root` (the verified read-only OCI image lower root) carries the
/// Codewire systemd workspace layer (`images/workspace/Dockerfile`, #6734).
pub(super) fn is_systemd_workspace_root(root: &Path) -> bool {
    let has_workspace_unit = root
        .join("etc/systemd/system/codewire-daemon.service")
        .symlink_metadata()
        .is_ok();
    has_systemd_binaries(root) && has_workspace_unit
}

/// Whether `root` should boot systemd under `CODEWIRE_WORKSPACE_INIT=auto`:
/// either it carries the Codewire systemd workspace layer (including images
/// derived `FROM ghcr.io/codewiresh/workspace`), or it carries `systemd`
/// binaries and sets OCI label `sh.codewire.init=systemd`.
pub(super) fn is_systemd_oci_root(root: &Path, labels: Option<&HashMap<String, String>>) -> bool {
    if is_systemd_workspace_root(root) {
        return true;
    }
    let opted_in = labels
        .and_then(|map| map.get(SYSTEMD_INIT_OCI_LABEL))
        .is_some_and(|value| value == "systemd");
    opted_in && has_systemd_binaries(root)
}

/// Resolve a hosted `standard` Pod's configured workspace init mode against
/// the mounted lower root and optional OCI image labels. Never returns `Auto`.
pub(super) fn resolve_hosted_workspace_init(
    configured: HostedWorkspaceInit,
    root: &Path,
    labels: Option<&HashMap<String, String>>,
) -> HostedWorkspaceInit {
    match configured {
        HostedWorkspaceInit::Image => HostedWorkspaceInit::Image,
        HostedWorkspaceInit::Systemd => HostedWorkspaceInit::Systemd,
        HostedWorkspaceInit::Auto => {
            if is_systemd_oci_root(root, labels) {
                HostedWorkspaceInit::Systemd
            } else {
                HostedWorkspaceInit::Image
            }
        }
    }
}

/// Resolve and record a hosted `standard` Pod's workspace init mode once the
/// image lower root is mounted.
pub(super) fn configure_hosted_workspace_init(
    root: &Path,
    labels: Option<&HashMap<String, String>>,
) {
    if RESOLVED_HOSTED_INIT.get().is_some() {
        return;
    }
    let Some(configured) = super::hosted::configured_workspace_init() else {
        return;
    };
    let resolved = resolve_hosted_workspace_init(configured, root, labels);
    let expect_user_manager = resolved == HostedWorkspaceInit::Systemd
        && (configured == HostedWorkspaceInit::Systemd || is_systemd_workspace_root(root));
    let _ = RESOLVED_HOSTED_INIT.set(resolved); // Set once per boot.
    let _ = HOSTED_EXPECT_USER_MANAGER.set(expect_user_manager); // Set once per boot.
}

/// Resolve a local VM's workspace init mode from the kernel command line and
/// verified read-only image lower root: an explicit `codewire.workspace_init=`
/// parameter wins, otherwise the presence of the workspace systemd layer in
/// `root` selects `Systemd` and custom images without it stay on `Image`.
pub(super) fn resolve_local_workspace_init(
    command_line: &str,
    root: &Path,
) -> Result<HostedWorkspaceInit> {
    match HostedWorkspaceInit::from_command_line(command_line)
        .context("parse local workspace init from kernel command line")?
    {
        Some(HostedWorkspaceInit::Auto) | None if is_systemd_workspace_root(root) => {
            Ok(HostedWorkspaceInit::Systemd)
        }
        Some(HostedWorkspaceInit::Auto) | None => Ok(HostedWorkspaceInit::Image),
        Some(mode) => Ok(mode),
    }
}

/// Resolve and record this local VM's workspace init mode once per boot.
pub(super) fn configure_local_workspace_init(root: &Path) -> Result<()> {
    if LOCAL_WORKSPACE_INIT.get().is_some() {
        return Ok(());
    }
    let command_line = fs::read_to_string("/proc/cmdline").context("read kernel command line")?;
    let mode = resolve_local_workspace_init(&command_line, root)?;
    let _ = LOCAL_WORKSPACE_INIT.set(mode); // Set once per boot.
    Ok(())
}

/// First-boot setup helper (`seed.setup().is_some()`): resolve local VM
/// workspace init against the freshly unpacked/attached `root` and apply
/// [`WorkspacePlan::with_systemd_workspace_user`] before persisting the plan.
pub(super) fn finalize_setup_plan_for_boot(
    hosted: bool,
    root: &Path,
    plan: WorkspacePlan,
) -> Result<WorkspacePlan> {
    if !hosted {
        configure_local_workspace_init(root)?;
    }
    if active() {
        plan.with_systemd_workspace_user(root)
            .context("resolve systemd workspace user identity")
    } else {
        Ok(plan)
    }
}

#[cfg(test)]
fn finalize_local_setup_plan(
    command_line: &str,
    root: &Path,
    plan: WorkspacePlan,
) -> Result<(HostedWorkspaceInit, WorkspacePlan)> {
    let mode = resolve_local_workspace_init(command_line, root)?;
    let plan = if mode == HostedWorkspaceInit::Systemd {
        plan.with_systemd_workspace_user(root)
            .context("resolve systemd workspace user identity")?
    } else {
        plan
    };
    Ok((mode, plan))
}

/// Whether this boot mounts a private delegated cgroup v2 subtree at
/// `/sys/fs/cgroup` inside the workspace container: always true for systemd
/// workspaces, and also true for non-confidential hosted `standard` microVMs
/// with `allow_root` so workloads can manage nested cgroup v2 subtrees inside
/// the KVM boundary. Confidential SEV-SNP and non-root containers keep their
/// existing posture unchanged.
pub(super) fn delegated_cgroup2_active(
    hosted_active: bool,
    confidential: bool,
    allow_root: bool,
    systemd_active: bool,
) -> bool {
    systemd_active || (hosted_active && !confidential && allow_root)
}

/// Guest-init side: when systemd or delegated cgroup v2 is active for this
/// boot, publish the private local marker (for `run_daemon`) and mount the
/// delegated cgroup v2 subtree.
pub(super) fn prepare_for_boot(hosted: bool, allow_root: bool, confidential: bool) -> Result<()> {
    let systemd = active();
    if systemd && !hosted {
        write_local_marker_at(Path::new(LOCAL_SYSTEMD_MARKER_PATH))?;
    }
    if delegated_cgroup2_active(hosted, confidential, allow_root, systemd) {
        prepare_cgroup2()?;
    }
    Ok(())
}

fn write_local_marker_at(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(b"systemd\n")
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Guest-daemon side: whether guest PID 1 marked this local boot as a systemd
/// workspace.
pub(super) fn local_marker_present() -> bool {
    local_marker_present_at(Path::new(LOCAL_SYSTEMD_MARKER_PATH))
}

fn local_marker_present_at(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Guest-init side for local VMs: wait for the workspace user manager bus to
/// appear within [`LOCAL_USER_MANAGER_READY_TIMEOUT`].
pub(super) fn wait_for_local_user_manager(
    uid: u32,
    workspace: &mut std::process::Child,
) -> Result<()> {
    let deadline = Instant::now() + LOCAL_USER_MANAGER_READY_TIMEOUT;
    wait_for_user_manager(uid, workspace, deadline)
}

/// Handshake frames exchanged over `WORKSPACE_READY_FD` before bootstrap so
/// guest init places container PID 1 into the delegated cgroup v2 subtree
/// prior to `unshare(CLONE_NEWCGROUP)`.
const CGROUP_JOIN_REQUEST: &[u8] = b"codewire-workspace-cgroup2-join-v1\n";
const CGROUP_JOIN_ACK: &[u8] = b"codewire-workspace-cgroup2-joined-v1\n";

/// Where container PID 1 mounts the delegated cgroup v2 subtree.
const CONTAINER_CGROUP_PATH: &str = "/sys/fs/cgroup";
/// Dedicated child cgroup holding the guest-init-spawned hosted daemon. Using
/// `init.scope` matches systemd's own PID 1 scope so systemd never prunes it
/// as an orphan unit at boot, while still keeping the container root cgroup
/// free of internal processes.
pub(super) const CONTAINER_DAEMON_SCOPE_PATH: &str = "/sys/fs/cgroup/init.scope";
pub(super) const CONTAINER_DAEMON_SCOPE_PROCS_PATH: &str = "/sys/fs/cgroup/init.scope/cgroup.procs";

/// Systemd units masked in `/run/systemd/system` for `standard` and local VM
/// workspaces: guest-local `docker-init` owns `/var/run/docker.sock` with lazy
/// socket activation outside the container, and `/etc/machine-id` is a
/// read-only runtime bind mount so committing it is a no-op.
const MASKED_RUNTIME_UNITS: [&str; 3] = [
    "docker.service",
    "docker.socket",
    "systemd-machine-id-commit.service",
];
/// Systemd units shipped under `/etc/systemd/system` in the unified `workspace`
/// image that must be masked there (since `/etc/systemd/system` outranks
/// `/run/systemd/system`): guest init spawns the hosted daemon directly on
/// `standard` Pods, and on local VMs the guest daemon runs outside the
/// container.
const MASKED_ETC_UNITS: [&str; 1] = ["codewire-daemon.service"];
const RUNTIME_SYSTEMD_UNITS_DIR: &str = "/run/systemd/system";
const ETC_SYSTEMD_UNITS_DIR: &str = "/etc/systemd/system";
const CONTAINER_RUN_LOCK_DIR: &str = "/run/lock";
const SYSTEMD_INIT_PATH: &str = "/sbin/init";

/// Linux `CGROUP2_SUPER_MAGIC` (`<linux/magic.h>`).
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
/// Linux `CAP_DAC_READ_SEARCH` bit index (`<linux/capability.h>`, word 0).
const CAP_DAC_READ_SEARCH_BIT: u32 = 2;
/// Linux `CAP_NET_ADMIN` bit index (`<linux/capability.h>`, word 0).
const CAP_NET_ADMIN_BIT: u32 = 12;
/// Linux `CAP_SYS_PTRACE` bit index (`<linux/capability.h>`, word 0).
const CAP_SYS_PTRACE_BIT: u32 = 19;
/// Linux `CAP_SYS_ADMIN` bit index (`<linux/capability.h>`, word 0).
const CAP_SYS_ADMIN_BIT: u32 = 21;
/// Linux `CAP_SYS_RESOURCE` bit index (`<linux/capability.h>`, word 0).
const CAP_SYS_RESOURCE_BIT: u32 = 24;
/// Linux `CAP_CHECKPOINT_RESTORE` bit index (`<linux/capability.h>`, word 1).
const CAP_CHECKPOINT_RESTORE_BIT: u32 = 40;

/// Kernel-level capabilities that must never appear in the workspace bounding
/// set (`<linux/capability.h>`).
const FORBIDDEN_WORKSPACE_BOUNDING_CAPS: [(&str, libc::c_ulong); 3] = [
    ("CAP_SYS_MODULE", 16),
    ("CAP_SYS_RAWIO", 17),
    ("CAP_SYS_BOOT", 22),
];

/// Bitmask of `codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES` across
/// Linux capability words 0 (bits 0..31) and 1 (bits 32..63). Never includes
/// `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, or `CAP_SYS_BOOT`.
pub(super) const WORKLOAD_ROOT_CAPABILITIES_MASK: u64 = (1_u64 << 0)  // CAP_CHOWN
    | (1_u64 << 1)  // CAP_DAC_OVERRIDE
    | (1_u64 << CAP_DAC_READ_SEARCH_BIT) // CAP_DAC_READ_SEARCH
    | (1_u64 << 3)  // CAP_FOWNER
    | (1_u64 << 4)  // CAP_FSETID
    | (1_u64 << 5)  // CAP_KILL
    | (1_u64 << 6)  // CAP_SETGID
    | (1_u64 << 7)  // CAP_SETUID
    | (1_u64 << 8)  // CAP_SETPCAP
    | (1_u64 << 10) // CAP_NET_BIND_SERVICE
    | (1_u64 << CAP_NET_ADMIN_BIT) // CAP_NET_ADMIN
    | (1_u64 << 13) // CAP_NET_RAW
    | (1_u64 << 18) // CAP_SYS_CHROOT
    | (1_u64 << CAP_SYS_PTRACE_BIT) // CAP_SYS_PTRACE
    | (1_u64 << CAP_SYS_ADMIN_BIT) // CAP_SYS_ADMIN
    | (1_u64 << CAP_SYS_RESOURCE_BIT) // CAP_SYS_RESOURCE
    | (1_u64 << 27) // CAP_MKNOD
    | (1_u64 << 29) // CAP_AUDIT_WRITE
    | (1_u64 << 31) // CAP_SETFCAP
    | (1_u64 << CAP_CHECKPOINT_RESTORE_BIT); // CAP_CHECKPOINT_RESTORE

/// Split a 64-bit Linux capability bitmask into v3 ABI word 0 (bits 0..31)
/// and word 1 (bits 32..63).
pub(super) const fn capability_mask_words(mask: u64) -> [u32; 2] {
    let bytes = mask.to_le_bytes();
    let low = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let high = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    [low, high]
}

/// Best-effort enable every controller listed in `cgroup.controllers` on
/// `cgroup_dir/cgroup.subtree_control`. Each controller is enabled individually
/// so an unsupported or unthreaded controller never blocks the rest.
pub(super) fn enable_available_cgroup_controllers(cgroup_dir: &Path) {
    let Ok(controllers) = fs::read_to_string(cgroup_dir.join("cgroup.controllers")) else {
        return;
    };
    let subtree_control = cgroup_dir.join("cgroup.subtree_control");
    for controller in controllers.split_whitespace() {
        if controller.is_empty() {
            continue;
        }
        // Best-effort: kernels differ on which controllers can be delegated at
        // a given hierarchy level; ignore individual EBUSY/EINVAL/ENOENT.
        let _ = fs::write(&subtree_control, format!("+{controller}\n"));
    }
}

/// Guest-init side: mount a private `cgroup2` hierarchy outside `runc`'s v1
/// mount, enable available controllers on its root `cgroup.subtree_control`,
/// and create the delegated `workspace` subtree.
pub(super) fn prepare_cgroup2() -> Result<()> {
    create_dir(Path::new(CGROUP2_MOUNT_PATH), 0o755)?;
    mount_fs(
        "cgroup2",
        CGROUP2_MOUNT_PATH,
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "nsdelegate",
    )
    .context("mount private cgroup v2 hierarchy")?;
    verify_cgroup2_filesystem(CGROUP2_MOUNT_PATH)?;
    enable_available_cgroup_controllers(Path::new(CGROUP2_MOUNT_PATH));
    create_dir(Path::new(CGROUP2_WORKSPACE_PATH), 0o755)?;
    Ok(())
}

/// Guest-init side: wait for container PID 1's cgroup v2 join request, place
/// it into `CGROUP2_WORKSPACE_PATH`, and acknowledge.
pub(super) fn serve_cgroup2_join(
    readiness: &mut UnixStream,
    workspace: &mut std::process::Child,
    deadline: Instant,
    canceled: &AtomicBool,
) -> Result<()> {
    let mut received = Vec::with_capacity(CGROUP_JOIN_REQUEST.len());
    let mut chunk = [0_u8; 64];
    while received.len() < CGROUP_JOIN_REQUEST.len() {
        ensure_workspace_start_active(deadline, canceled)?;
        if workspace
            .try_wait()
            .context("observe workspace container during cgroup2 join")?
            .is_some()
        {
            bail!("workspace container exited before cgroup2 join");
        }
        match readiness.read(&mut chunk) {
            Ok(0) => bail!("workspace readiness channel closed before cgroup2 join"),
            Ok(read) => {
                received.extend_from_slice(&chunk[..read]);
                ensure!(
                    CGROUP_JOIN_REQUEST.starts_with(&received),
                    "unexpected message before cgroup2 join"
                );
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error).context("read cgroup2 join request"),
        }
    }
    let init_pid = wait_for_container_init_pid(workspace, deadline, canceled)?;
    let procs = Path::new(CGROUP2_WORKSPACE_PATH).join("cgroup.procs");
    fs::write(&procs, format!("{init_pid}\n"))
        .with_context(|| format!("move container PID {init_pid} into {}", procs.display()))?;
    readiness
        .write_all(CGROUP_JOIN_ACK)
        .context("acknowledge cgroup2 join")?;
    readiness.flush().context("flush cgroup2 join ack")
}

fn wait_for_container_init_pid(
    workspace: &mut std::process::Child,
    deadline: Instant,
    canceled: &AtomicBool,
) -> Result<i32> {
    loop {
        ensure_workspace_start_active(deadline, canceled)?;
        if let Some(pid) = super::shutdown::container_init_pid() {
            return Ok(pid);
        }
        if workspace
            .try_wait()
            .context("observe workspace container waiting for init PID")?
            .is_some()
        {
            bail!("workspace container exited before reporting init PID");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Container-PID-1 side: ask guest init to move us into the delegated cgroup
/// v2 subtree, unshare the cgroup namespace, mount `/sys/fs/cgroup`, move PID 1
/// into `init.scope` so the container root cgroup stays free of internal
/// processes, enable available controllers in `cgroup.subtree_control`, and
/// enforce the workspace capability bounds.
pub(super) fn prepare_container_cgroup2(deadline: Instant) -> Result<()> {
    request_cgroup2_join(deadline)?;
    // SAFETY: `unshare(CLONE_NEWCGROUP)` requires no pointers and isolates our
    // cgroup namespace root to the delegated `workspace` subtree.
    if unsafe { libc::unshare(libc::CLONE_NEWCGROUP) } == -1 {
        return Err(io::Error::last_os_error()).context("unshare workspace cgroup namespace");
    }
    mount_fs(
        "cgroup2",
        CONTAINER_CGROUP_PATH,
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "nsdelegate",
    )
    .context("mount delegated cgroup v2 at /sys/fs/cgroup")?;
    verify_cgroup2_filesystem(CONTAINER_CGROUP_PATH)?;
    create_dir(Path::new(CONTAINER_DAEMON_SCOPE_PATH), 0o755)?;
    fs::write(CONTAINER_DAEMON_SCOPE_PROCS_PATH, b"1\n")
        .context("move container PID 1 into init.scope")?;
    enable_available_cgroup_controllers(Path::new(CONTAINER_CGROUP_PATH));
    enforce_workspace_capabilities()
}

/// Container-PID-1 side: set up the delegated cgroup v2 subtree, create the
/// daemon scope, enforce workspace capability bounds, and mask conflicting
/// systemd units.
pub(super) fn prepare_container_for_systemd(deadline: Instant) -> Result<()> {
    prepare_container_cgroup2(deadline)?;
    prepare_runtime_directories_and_masks(
        Path::new(CONTAINER_RUN_LOCK_DIR),
        Path::new(RUNTIME_SYSTEMD_UNITS_DIR),
        Path::new(ETC_SYSTEMD_UNITS_DIR),
    )
}

fn request_cgroup2_join(deadline: Instant) -> Result<()> {
    // Borrow `WORKSPACE_READY_FD` without closing it; `BootstrapChild` and
    // `publish_workspace_readiness` continue using the same descriptor.
    let mut borrowed = unsafe {
        // SAFETY: `WORKSPACE_READY_FD` is open for this process's lifetime
        // until `publish_workspace_readiness` takes ownership.
        let duplicated = rustix::io::fcntl_dupfd_cloexec(
            std::os::fd::BorrowedFd::borrow_raw(WORKSPACE_READY_FD),
            10,
        )
        .context("duplicate workspace readiness channel for cgroup2 join")?;
        UnixStream::from(duplicated)
    };
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_secs(1));
    borrowed
        .set_read_timeout(Some(timeout))
        .context("bound cgroup2 join read")?;
    borrowed
        .set_write_timeout(Some(timeout))
        .context("bound cgroup2 join write")?;
    borrowed
        .write_all(CGROUP_JOIN_REQUEST)
        .context("request delegated cgroup2 join")?;
    borrowed.flush().context("flush delegated cgroup2 join")?;
    let mut ack = [0_u8; CGROUP_JOIN_ACK.len()];
    borrowed
        .read_exact(&mut ack)
        .context("receive delegated cgroup2 join acknowledgement")?;
    ensure!(
        ack == CGROUP_JOIN_ACK,
        "invalid delegated cgroup2 join acknowledgement"
    );
    Ok(())
}

/// Clear ambient capabilities, restrict effective/permitted capabilities to
/// [`WORKLOAD_ROOT_CAPABILITIES_MASK`], and fail closed if any forbidden
/// kernel-level capability (`CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`)
/// is present in the bounding set. `CAP_SYS_ADMIN` remains in the VM workspace
/// bounding set so in-VM CRIU (`unshare(CLONE_NEWNET)` during `kerndat_init`
/// and dump/restore) works inside the VM boundary (#7119).
fn enforce_workspace_capabilities() -> Result<()> {
    // SAFETY: `PR_CAP_AMBIENT` with `PR_CAP_AMBIENT_CLEAR_ALL` takes zeroes.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } == -1
    {
        return Err(io::Error::last_os_error()).context("clear ambient capabilities");
    }
    set_workload_root_capabilities()
        .context("restrict workspace capabilities after cgroup mount")?;
    for (name, cap) in FORBIDDEN_WORKSPACE_BOUNDING_CAPS {
        // SAFETY: `PR_CAPBSET_READ` queries whether the bit is in `CapBnd`.
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
        ensure!(
            present == 0,
            "{name} unexpectedly present in workspace bounding set"
        );
    }
    Ok(())
}

pub(super) fn workload_root_capability_data() -> [LinuxCapabilityData; 2] {
    let [low, high] = capability_mask_words(WORKLOAD_ROOT_CAPABILITIES_MASK);
    [
        LinuxCapabilityData {
            effective: low,
            permitted: low,
            inheritable: 0,
        },
        LinuxCapabilityData {
            effective: high,
            permitted: high,
            inheritable: 0,
        },
    ]
}

fn set_workload_root_capabilities() -> io::Result<()> {
    let mut header = LinuxCapabilityHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = workload_root_capability_data();
    // SAFETY: `header` and `data` match the Linux v3 `capset` ABI layout.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn prepare_runtime_directories_and_masks(
    run_lock_dir: &Path,
    runtime_units_dir: &Path,
    etc_units_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(run_lock_dir)
        .with_context(|| format!("create {}", run_lock_dir.display()))?;
    mask_units_in(runtime_units_dir, &MASKED_RUNTIME_UNITS)?;
    mask_units_in(etc_units_dir, &MASKED_ETC_UNITS)?;
    Ok(())
}

fn mask_units_in(units_dir: &Path, units: &[&str]) -> Result<()> {
    fs::create_dir_all(units_dir).with_context(|| format!("create {}", units_dir.display()))?;
    for unit in units {
        let link = units_dir.join(unit);
        if link.symlink_metadata().is_ok() {
            fs::remove_file(&link).with_context(|| format!("replace {}", link.display()))?;
        }
        symlink("/dev/null", &link)
            .with_context(|| format!("mask systemd unit {}", link.display()))?;
    }
    Ok(())
}

/// Open the hosted daemon's dedicated cgroup v2 `cgroup.procs` file so
/// `spawn_workspace_process` can move the daemon out of the container root
/// cgroup before dropping uid/gid.
pub(super) fn open_daemon_scope_procs() -> Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .open(CONTAINER_DAEMON_SCOPE_PROCS_PATH)
        .context("open init.scope cgroup.procs")
}

/// Container-PID-1 side: hand PID 1 over to `/sbin/init` (`systemd`).
/// Never returns on success.
pub(super) fn exec_systemd() -> Result<()> {
    // Restore the workspace root capability set (matching `CapBnd`, without
    // kernel-level caps like `CAP_SYS_MODULE`/`CAP_SYS_RAWIO`/`CAP_SYS_BOOT`)
    // so systemd can manage units and user sessions cleanly.
    set_workload_root_capabilities().context("set systemd capability set")?;

    let program = CString::new(SYSTEMD_INIT_PATH).expect("static path has no NUL");
    let argv = [program.as_ptr(), std::ptr::null()];
    let env_entries = [
        CString::new("container=oci").expect("static env has no NUL"),
        CString::new("HOME=/root").expect("static env has no NUL"),
        CString::new("USER=root").expect("static env has no NUL"),
        CString::new("SHELL=/bin/sh").expect("static env has no NUL"),
        CString::new("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .expect("static env has no NUL"),
        CString::new("LANG=C.UTF-8").expect("static env has no NUL"),
    ];
    let mut envp: Vec<*const libc::c_char> = env_entries.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());

    // SAFETY: `program`, `argv`, and `envp` are valid NUL-terminated arrays
    // kept alive through the `execve` call. All private init descriptors
    // (readiness, listener, log pipe) are either already closed or `O_CLOEXEC`.
    unsafe {
        libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }
    Err(io::Error::last_os_error()).context("exec /sbin/init for systemd workspace")
}

/// Guest-init side: wait for the container's workspace user manager bus
/// (`/run/user/<uid>/bus`) to appear so `systemctl --user` works immediately
/// once the sandbox reports ready.
pub(super) fn wait_for_user_manager(
    uid: u32,
    workspace: &mut std::process::Child,
    deadline: Instant,
) -> Result<()> {
    let mut cached_init_pid = None;
    loop {
        if let Some(status) = workspace
            .try_wait()
            .context("observe systemd workspace container while waiting for user manager")?
        {
            bail!("systemd workspace container exited ({status}) before user manager became ready");
        }
        let init_pid = match cached_init_pid {
            Some(pid) => Some(pid),
            None => {
                cached_init_pid = super::shutdown::container_init_pid();
                cached_init_pid
            }
        };
        if let Some(init_pid) = init_pid {
            let bus = format!("/proc/{init_pid}/root/run/user/{uid}/bus");
            if fs::symlink_metadata(&bus).is_ok() {
                return Ok(());
            }
        }
        ensure!(
            Instant::now() < deadline,
            "systemd user manager (/run/user/{uid}/bus) did not become ready in time"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Guest-init side: verify `path` is mounted as `cgroup2`.
fn verify_cgroup2_filesystem(path: &str) -> Result<()> {
    let mut statistics: libc::statfs = unsafe { std::mem::zeroed() };
    let target = CString::new(path).context("cgroup2 path contains NUL")?;
    // SAFETY: `target` is NUL-terminated and `statistics` is a valid stack struct.
    if unsafe { libc::statfs(target.as_ptr(), &mut statistics) } == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("inspect cgroup v2 mount at {path}"));
    }
    ensure!(
        u64::try_from(statistics.f_type).unwrap_or_default() == CGROUP2_SUPER_MAGIC,
        "cgroup v2 mount at {path} has the wrong filesystem type"
    );
    Ok(())
}

/// Ensure `XDG_RUNTIME_DIR=/run/user/<uid>` is present in the hosted daemon's
/// environment so every session it spawns reaches the workspace user's systemd
/// manager.
pub(super) fn ensure_xdg_runtime_dir(environment: &mut Vec<String>, uid: u32) {
    let value = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
    environment.retain(|entry| {
        entry
            .split_once('=')
            .is_none_or(|(key, _)| key != "XDG_RUNTIME_DIR")
    });
    environment.push(value);
}

#[cfg(test)]
mod tests;
