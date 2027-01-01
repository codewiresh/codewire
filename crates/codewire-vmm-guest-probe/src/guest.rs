use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    FileType as RustixFileType, Mode as RustixMode, OFlags as RustixOFlags, ResolveFlags,
};
use rustix::io::Errno as RustixErrno;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::net::{TcpListener, UnixStream as TokioUnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Semaphore;
use tokio::sync::watch;
use tokio::{io::AsyncWriteExt, io::unix::AsyncFd};
use tokio_stream::Stream;
use tokio_vsock::{
    Incoming, VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener, VsockStream,
};
use zeroize::Zeroizing;

use crate::cw_runtime::{
    CW_RUNTIME_DISK_SERIAL, CW_RUNTIME_MAX_BYTES, CW_RUNTIME_MAX_CATALOG,
    CW_RUNTIME_MAX_PROVENANCE, CW_RUNTIME_ROOT, CW_RUNTIME_SOURCE, CwRuntimeCatalog,
};
use crate::setup_apply::{
    OCI_LOWER_ROOT_MODE, SetupApplyError, apply_setup_layers, verify_completed_setup_generation,
};
use crate::setup_archive::ArchiveError;
use crate::setup_verify::{SetupContentError, verify_setup_contents};
use crate::workspace_plan::{
    ACTIVE_WORKSPACE_PLAN_PATH, CONTAINER_PLAN_PATH, MAX_PLAN_BYTES, WORKSPACE_PLAN_PATH,
    WorkspaceIdentity, WorkspacePlan,
};
use crate::{
    DIRECT_SHARE_PLAN_PATH, DOCKER_DISK_SERIAL, DirectSharePlan, GUEST_PROGRESS_VSOCK_PORT,
    GuestBootStage, MAX_DIRECT_SHARE_PLAN_BYTES, MAX_SKILL_SNAPSHOT_PLAN_BYTES, PROGRESS_FRAME_LEN,
    PROGRESS_REQUEST_LEN, ProgressFrame, ProgressRequest, ROOT_DISK_SERIAL, SEED_DISK_SERIAL,
    SEED_LEN, SETUP_DISK_SERIAL, SETUP_HEADER_LEN, SKILL_SNAPSHOT_CONTENT_PATH,
    SKILL_SNAPSHOT_PLAN_PATH, STATE_DISK_SERIAL, Seed, SetupArchitecture, SetupBinding,
    SetupHeader, Sha256Value, SkillProjectionRoot, SkillSnapshotPlan,
};
use codewire_network_session::guest::GuestHandshakeError;
use codewire_network_session::{
    GUEST_NETWORK_VSOCK_PORT, NETWORK_HOST_READY_TIMEOUT_SECONDS, NetworkKey,
};

mod bootstrap;
mod cpu_hotplug;
mod daemon_log;
mod disk_resize;
mod disks;
mod docker_daemon;
mod docker_root;
mod gh_projection;
use bootstrap::runtime_path_environment;
use bootstrap::with_boot_selection;
pub mod confidential;
pub mod egress_trust;
mod export_capture;
mod hosted;
mod hosted_ingress;
pub(crate) mod hosted_oci;
mod image_attach;
mod image_build;
mod interception;
mod network_check;
mod network_rekey;
mod network_status;
mod network_topology;
use network_topology::{verify_boot_topology, verify_isolated_tun};
mod oci_config;
mod oci_pull;
mod runc_config;
mod setup_capture;
mod shutdown;
mod ssh_known_hosts;
mod systemd_init;
pub mod trim;
mod vm_only;
pub use volumes::{run_mount_volume_in_ns, run_unmount_volume_in_ns};
mod volumes;
mod vsock_isolation;
mod workload_execution;
mod workspace_failure;
mod workspace_tmp;
mod zram;
use workspace_failure::{WORKSPACE_FAILURE_FRAMES, fail_workspace_init};

use bootstrap::{BootstrapChild, BootstrapParent};
use codewire_daemon::execution::BootstrapPhase;
pub use disks::find_disk_by_serial;
use disks::{ensure_disk_serial_absent, validate_block_device, wait_for_disk_by_serial};
pub use docker_daemon::run_docker_namespace_init;
use docker_daemon::{ensure_docker_host_mount_confined, start_docker_daemon};
use docker_root::{DOCKER_ROOT_PATH, docker_tooling_present, prepare_docker_root};
use gh_projection::prepare_gh_projection;
#[cfg(test)]
use gh_projection::prepare_gh_projection_at;
pub use hosted_ingress::{
    report_boot_failure as report_hosted_boot_failure,
    run_listener_check as run_hosted_listener_check,
    send_boot_failure_to as send_hosted_boot_failure_to,
};
pub use network_check::run_network_check;
use network_status::{
    NETWORK_AGENT_FAILURE_STAGES, NETWORK_AGENT_GENERIC_FAILURE_STAGE,
    NETWORK_AGENT_HOST_FAILURE_STAGE, NETWORK_STATUS_VALUES, handshake_failure_stage,
    handshake_status,
};
#[cfg(test)]
use oci_config::workspace_oci_config;
use oci_config::workspace_oci_config_with_cw;

pub const INIT_PATH: &str = "/init";
pub const STATE_MOUNT_PATH: &str = "/state";
pub const ROOT_MOUNT_PATH: &str = "/generation";
pub const WORKSPACE_PATH: &str = "/workspace";
pub const CONTROL_PATH: &str = "/state/codewire";
pub const BOOT_STAGE_PATH: &str = "/state/codewire/boot-stage";
pub const NETWORK_STATUS_PATH: &str = "/state/codewire/network-status";
pub const NONCE_PATH: &str = "/state/codewire/nonce";
pub const POWEROFF_MARKER_PATH: &str = "/state/codewire/poweroff.accepted";
/// The environment whose delivered agent logins this state disk may hold.
pub const LOGIN_ENVIRONMENT_PATH: &str = "/state/codewire/login-environment";
pub const IDENTITY_MARKER: &str = "CWIDENTITY1";
pub const NONCE_MARKER: &str = "CWNONCE1";
pub const NETWORK_MARKER: &str = "CWNETWORK2 isolated-tun";
pub const POWEROFF_MARKER: &str = "CWPOWEROFF1 accepted";
pub const RUNC_PATH: &str = "/sbin/runc";
pub const RUNC_STATE_PATH: &str = "/run/codewire/runc";
pub const RUNC_PROCESS_PATH: &str = "/run/codewire/exec";
pub const WORKSPACE_CONTAINER_ID: &str = "codewire-workspace";
pub const CONTAINER_INIT_PATH: &str = "/run/codewire-runtime/init";

const HOME_MERGED_PATH: &str = "/run/codewire/home";
const EMPTY_HOME_LOWER_PATH: &str = "/run/codewire/empty-home";
const RUNC_BUNDLE_PATH: &str = "/generation/bundle";
const RUNC_CONFIG_PATH: &str = "/generation/bundle/config.json";
const RUNC_LOG_PATH: &str = "/state/codewire/runc.log";
const RUNC_STDERR_PATH: &str = "/state/codewire/runc.stderr";
const RUNC_LOG_LIMIT: u64 = 64 * 1024;
const CGROUP_ROOT_PATH: &str = "/sys/fs/cgroup";
const CGROUP_HIERARCHY_PATH: &str = "/sys/fs/cgroup/codewire";
/// Bind the cgroup v1 controllers required by guest PID 1, `runc` (`devices`),
/// `WorkloadCgroup` (`freezer`, `pids`), and guest-local `dockerd` (`cpu` CFS
/// quota for `docker run --cpus` and `cpuacct` for container CPU accounting),
/// leaving `memory`, `io`, and `cpuset` free for the delegated cgroup v2
/// hierarchy mounted at `/sys/fs/cgroup` inside non-confidential standard VMs.
pub(crate) const WORKLOAD_CGROUP_V1_CONTROLLERS: &str = "cpu,cpuacct,devices,freezer,pids";
const CGROUP2_MOUNT_PATH: &str = "/run/codewire/cgroup2";
const CGROUP2_WORKSPACE_PATH: &str = "/run/codewire/cgroup2/workspace";
const ROOT_LOWER_PATH: &str = "/generation/lower";

/// The overlay's lower for this boot (#4646).
fn root_lower_path() -> &'static str {
    image_attach::lower_path(ROOT_LOWER_PATH)
}
const ROOT_UPPER_PATH: &str = "/generation/upper";
const ROOT_WORK_PATH: &str = "/generation/work";
const ROOT_MERGED_PATH: &str = "/generation/merged";
const CONTAINER_CONTROL_PATH: &str = "/run/codewire/container";
const LOCAL_IDENTITY_RUN_PATH: &str = "/run/codewire/identity-run";
const CONTAINER_IDENTITY_PATH: &str = "/run/codewire/container/identity.json";
const CONTAINER_MACHINE_ID_PATH: &str = "/run/codewire/container/machine-id";
const CONTAINER_HOSTNAME: &str = "codewire";
const CONTAINER_HOSTNAME_PATH: &str = "/run/codewire/container/hostname";
const CONTAINER_HOSTS_PATH: &str = "/run/codewire/container/hosts";
const CONTAINER_RESOLV_CONF_PATH: &str = "/run/codewire/container/resolv.conf";
const CONTAINER_POWEROFF_SOCKET: &str = "/run/codewire/container/poweroff.sock";
const DOCKER_DATA_PATH: &str = "/var/lib/docker";
const DOCKER_RUNTIME_PATH: &str = "/run/codewire/docker";
const DOCKER_SOCKET_PATH: &str = "/run/codewire/docker/docker.sock";
const DOCKER_ROOT_BINARY_PATH: &str = "/usr/local/bin/dockerd";
/// The environment's own Docker, and nothing of the platform's: socket
/// forwards may reach this one `/run/codewire-*` directory
/// (`codewire_daemon::platform_sockets`, `DOCKER_RUNTIME_DIRECTORY`, #5608),
/// so no platform socket or mount may ever be put here.
const CONTAINER_DOCKER_RUNTIME_PATH: &str = "/run/codewire-docker";
const CONTAINER_DOCKER_SOCKET_PATH: &str = "/run/codewire-docker/docker.sock";
const CONTAINER_DOCKER_ENABLED_PATH: &str = "/run/codewire-docker/.enabled";
const DOCKER_ENABLED_PATH: &str = "/run/codewire/docker/.enabled";
const CONTAINER_DEFAULT_DOCKER_SOCKET_PATH: &str = "/run/docker.sock";
const DOCKERD_PATH: &str = "/generation/merged/usr/local/bin/dockerd";
const DOCKER_START_TIMEOUT: Duration = Duration::from_secs(15);
const CREDENTIAL_INGRESS_SOCKET: &str = "/run/codewire/container/credential.sock";
const CONTAINER_CONTROL_DESTINATION: &str = "/run/codewire-host";
const CONTAINER_IDENTITY_DESTINATION: &str = "/run/codewire-host/identity.json";
const CONTAINER_MACHINE_ID_DESTINATION: &str = "/etc/machine-id";
const CONTAINER_HOSTNAME_DESTINATION: &str = "/etc/hostname";
const CONTAINER_HOSTS_DESTINATION: &str = "/etc/hosts";
const CONTAINER_RESOLV_CONF_DESTINATION: &str = "/etc/resolv.conf";
const CONTAINER_POWEROFF_DESTINATION: &str = "/run/codewire-host/poweroff.sock";
const CONTAINER_CREDENTIAL_SOCKET: &str = codewire_access::MANAGED_HTTP_NATIVE_SOCKET;
/// Codewire's `gh` configuration on the read-only control mount, which the
/// workspace sees as [`codewire_access::GH_NATIVE_CONFIG_DIR`].
const CONTAINER_GH_CONFIG_PATH: &str = "/run/codewire/container/gh";
// Completion belongs to the extant root, not the shared workspace/home disk.
// Rebuilding a lost root must install again; an intact rollback root must not.
const INSTALL_STATE_PATH: &str = "/generation/install.state";
const CONTAINER_INSTALL_STATE_PATH: &str = "/run/codewire-runtime/install.state";
const PERSISTENT_PROBE_PATH: &str = "/state/probe";
const CONTAINER_PROBE_DESTINATION: &str = "/run/codewire-probe";
const CONTAINER_NONCE_PATH: &str = "/run/codewire-probe/nonce";
const WORKSPACE_OWNER_VERSION_PATH: &str = "/state/codewire/workspace-owner.version";
const PENDING_INSTALL_STATE: &[u8] = b"codewire-workspace-install-v1 pending\n";
const INITIAL_OWNERSHIP_ENTRY_LIMIT: usize = 1_000_000;
const CONTAINER_POWEROFF_MARKER_PATH: &str = "/run/codewire-probe/poweroff.accepted";
const WORKSPACE_START_TIMEOUT: Duration = Duration::from_secs(600);
const WORKSPACE_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const RUNC_CONTROL_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_MESSAGE_LIMIT: usize = 32;
const WORKSPACE_READY_FD: RawFd = 3;
const NETWORK_AGENT_READY_FD: RawFd = 3;
const NETWORK_AGENT_READY: &[u8] = b"CWNETG1 namespace-ready\n";
const NETWORK_AGENT_HOST_READY: &[u8] = b"CWNETG1 host-ready\n";
const NETWORK_NAMESPACE_PATH: &str = "/run/codewire/netns/workspace";
/// Private platform-peer network namespace in broker-mode hosted Sandbox VMs
/// (`codewire.hosted_broker=1`), holding `eth0` outside the workspace container
/// (#8581).
const PLATFORM_NETWORK_NAMESPACE_PATH: &str = "/run/codewire/netns/platform";
const NETWORK_NAMESPACE_DIRECTORY: &str = "/run/codewire/netns";
const NETWORK_INTERFACE: &str = "cw0";
const NETWORK_GUEST_ADDRESS: &str = "192.0.2.2/30";
const NETWORK_GATEWAY_ADDRESS: &str = "192.0.2.1";
const NETWORK_MTU: usize = 1_500;
const NETWORK_AGENT_START_TIMEOUT: Duration = Duration::from_secs(10);
const NETWORK_AGENT_HOST_TIMEOUT: Duration =
    Duration::from_secs(NETWORK_HOST_READY_TIMEOUT_SECONDS);
const NETWORK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const NSFS_MAGIC: u64 = 0x6e73_6673;
const CREDENTIAL_FORWARDER_READY_FD: RawFd = 4;
const WORKSPACE_READY_LIMIT: usize = 96;
const CREDENTIAL_FORWARDER_READY: &[u8] = b"CWCREDS1 ready\n";
const CREDENTIAL_FORWARDER_START_TIMEOUT: Duration = Duration::from_secs(5);
const CREDENTIAL_FORWARDER_CONNECTION_LIMIT: usize = 32;

const SYS_BLOCK_PATH: &str = "/sys/class/block";
const DEV_PATH: &str = "/dev";
const DISK_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const PROGRESS_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const HOST_ONLY_REJECTION_BUDGET: usize = 32;
const NONCE_MAX_LEN: usize = 256;
const READ_LIMIT: usize = 4097;
const RUNC_PROCESS_SPEC_LIMIT: u64 = 1024 * 1024;
const PERSISTENT_WORKSPACE_PATH: &str = "/state/workspace";
const PERSISTENT_HOME_PATH: &str = "/state/home";
const PERSISTENT_HOME_WORK_PATH: &str = "/state/home-work";
const PERSISTENT_AGENT_HOMES_PATH: &str = "/state/agent-homes";
const PERSISTENT_CODEX_HOME_PATH: &str = "/state/agent-homes/codex";
/// Backing directories on `/state` in unified single-disk layout (#7265).
const UNIFIED_GENERATIONS_PATH: &str = "/state/generations";
const UNIFIED_DOCKER_DATA_PATH: &str = "/state/docker";

static POWEROFF_REQUESTED: AtomicBool = AtomicBool::new(false);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static BOOT_PROGRESS: OnceLock<watch::Sender<BootProgressSnapshot>> = OnceLock::new();
/// The highest progress sequence written and flushed to the host.
static PROGRESS_SERVED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootProgressSnapshot {
    sequence: u64,
    stage: GuestBootStage,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct LinuxCapabilityHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxCapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[path = "checkpoint.rs"]
mod checkpoint;

/// The optional root and Docker block disks (present only in legacy 3-disk
/// layout), and the cw runtime and image disks the seed asks for: each found
/// by its serial, validated, and distinct from every other guest disk. The cw
/// runtime and image disks are mounted here.
fn admit_disks(
    seed: &Seed,
    seed_device: &Path,
    state_device: &Path,
    disk_layout: &crate::hosted_control::HostedDiskLayout,
) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<CwRuntimeCatalog>)> {
    let (root_device, docker_device) = match disk_layout {
        crate::hosted_control::HostedDiskLayout::Legacy => {
            let root_device = wait_for_disk_by_serial(
                Path::new(SYS_BLOCK_PATH),
                Path::new(DEV_PATH),
                ROOT_DISK_SERIAL,
                DISK_DISCOVERY_TIMEOUT,
            )?;
            ensure!(
                state_device != seed_device
                    && state_device != root_device
                    && seed_device != root_device,
                "state, root, and seed disks must resolve to distinct devices"
            );
            validate_block_device(&root_device)?;
            let docker_device = if seed.docker_data_disk() {
                let device = wait_for_disk_by_serial(
                    Path::new(SYS_BLOCK_PATH),
                    Path::new(DEV_PATH),
                    DOCKER_DISK_SERIAL,
                    DISK_DISCOVERY_TIMEOUT,
                )?;
                ensure!(
                    device != state_device && device != root_device && device != seed_device,
                    "Docker data disk must be distinct from every existing guest disk"
                );
                validate_block_device(&device)?;
                Some(device)
            } else {
                None
            };
            (Some(root_device), docker_device)
        }
        crate::hosted_control::HostedDiskLayout::Unified { root_generation } => {
            ensure!(
                seed.hosted(),
                "unified disk layout is admitted only for hosted standard Pods"
            );
            ensure!(
                state_device != seed_device,
                "state and seed disks must resolve to distinct devices"
            );
            if let Some(binding) = seed.setup() {
                ensure!(
                    binding.root_generation().to_string() == *root_generation,
                    "unified disk root generation disagrees with setup binding"
                );
            }
            ensure_disk_serial_absent(
                Path::new(SYS_BLOCK_PATH),
                Path::new(DEV_PATH),
                ROOT_DISK_SERIAL,
            )?;
            ensure_disk_serial_absent(
                Path::new(SYS_BLOCK_PATH),
                Path::new(DEV_PATH),
                DOCKER_DISK_SERIAL,
            )?;
            (None, None)
        }
    };
    let cw_runtime_catalog = if let Some(expected) = seed.cw_runtime_catalog_sha256() {
        let device = wait_for_disk_by_serial(
            Path::new(SYS_BLOCK_PATH),
            Path::new(DEV_PATH),
            CW_RUNTIME_DISK_SERIAL,
            DISK_DISCOVERY_TIMEOUT,
        )?;
        ensure!(
            device != state_device
                && root_device.as_ref() != Some(&device)
                && device != seed_device
                && docker_device.as_ref() != Some(&device),
            "cw runtime disk must be distinct from every existing guest disk"
        );
        validate_block_device(&device)?;
        Some(mount_cw_runtime_catalog(&device, expected, false)?)
    } else {
        ensure!(
            !Path::new(CW_RUNTIME_SOURCE).try_exists()?,
            "cw runtime source is not bound to this boot"
        );
        None
    };
    if seed.image_disk() {
        let mut others = vec![state_device, seed_device];
        others.extend(root_device.as_deref());
        others.extend(docker_device.as_deref());
        image_attach::mount(&others)?;
    }
    Ok((root_device, docker_device, cw_runtime_catalog))
}

pub fn run_init() -> Result<()> {
    // Keep the startup capability in the actual sealed guest ELF. Host
    // preflight reads it from the admitted boot image without executing it.
    std::hint::black_box(crate::GUEST_RUNTIME_ABI_MARKER);
    std::hint::black_box(crate::GUEST_CHECKPOINT_ABI_MARKER);
    std::hint::black_box(crate::GUEST_CHECKPOINT_THAW_CLOCK_MARKER);
    std::hint::black_box(crate::cw_runtime_live::LIVE_RUNTIME_CAPABILITY_MARKER);
    std::hint::black_box(crate::VM_ONLY_CAPABILITY_MARKER);
    std::hint::black_box(crate::WORKSPACE_ROOT_SHARE_CAPABILITY_MARKER);
    std::hint::black_box(crate::INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER);
    ensure!(
        unsafe { libc::getpid() } == 1,
        "guest init must run as PID 1"
    );
    POWEROFF_REQUESTED.store(false, Ordering::Release);

    mount_minimal_filesystems()?;
    cpu_hotplug::start();
    crate::rtc_clock::follow_if_requested()?;
    install_poweroff_handlers()?;

    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline")
        && confidential::is_confidential_cmdline(&cmdline)
    {
        return confidential::run(&cmdline);
    }

    let seed_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        SEED_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    validate_block_device(&seed_device)?;
    let seed = read_seed_file(&seed_device)?;
    if seed.image_build() {
        return image_build::run(&seed, &seed_device);
    }
    if seed.oci_pull() {
        return oci_pull::run(&seed, &seed_device);
    }
    if seed.export_capture() {
        return export_capture::run(&seed, &seed_device);
    }
    let state_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        STATE_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    validate_block_device(&state_device)?;
    mount_state(&state_device)?;
    create_dir(Path::new(CONTROL_PATH), 0o700)?;
    record_boot_stage("state-mounted")?;
    mount_workspace_cgroups()?;
    record_boot_stage("cgroups-ready")?;
    zram::configure_default();

    let cmdline = fs::read_to_string("/proc/cmdline").context("read guest kernel command line")?;
    let disk_layout = crate::hosted_control::HostedDiskLayout::from_command_line(&cmdline)
        .context("parse guest disk layout from kernel command line")?;
    let (root_device, docker_device, cw_runtime_catalog) =
        admit_disks(&seed, &seed_device, &state_device, &disk_layout)?;
    record_boot_stage("disks-admitted")?;
    match &disk_layout {
        crate::hosted_control::HostedDiskLayout::Legacy => {
            let root_device = root_device
                .as_deref()
                .context("legacy disk layout requires a root generation block device")?;
            mount_root_generation(root_device)?;
            if let Some(device) = docker_device.as_deref() {
                mount_docker_data(device)?;
            }
        }
        crate::hosted_control::HostedDiskLayout::Unified { root_generation } => {
            mount_unified_root_generation(root_generation)?;
            if seed.docker_data_disk() {
                mount_unified_docker_data()?;
            }
        }
    }
    record_boot_stage("root-mounted")?;
    create_state_layout()?;
    // The bootstrap remains an immutable disk. On Gen 2+ (`selection.json`
    // already sealed with fs-verity) initialization completes in < 2 ms; on
    // Gen 1, prepare the view + launcher synchronously (~25 ms) so `runc`
    // bind-mounts succeed immediately while `run_daemon` publishes and
    // fs-verity-seals the ~187 MiB member in the background after binding
    // AF_VSOCK (single publisher owner, zero lock contention).
    if let Some(catalog) = cw_runtime_catalog.as_ref() {
        let selector_path =
            Path::new(crate::cw_runtime_live::LIVE_RUNTIME_VIEW).join("selection.json");
        if selector_path.symlink_metadata().is_ok() {
            if let Some(cache) = initialize_live_cw_runtime(&seed, Some(catalog))? {
                drop(cache);
            }
        } else {
            crate::cw_runtime_publisher::RuntimeCache::prepare_view_launcher(Path::new(INIT_PATH))?;
        }
    }

    // Validate the complete seed before starting anything that accepts guest
    // control traffic. The child deliberately rereads it from the immutable
    // disk rather than inheriting the token through argv or environment.
    start_boot_progress(&seed, GuestBootStage::RootMounted)?;
    trim::start(disk_layout.is_unified())?;
    checkpoint::start(disk_layout.is_unified())?;
    let hosted = seed.hosted().then(|| hosted::start(&seed)).transpose()?;
    let plan = if let Some(binding) = seed.setup() {
        let mut persistent = vec![state_device.as_path(), seed_device.as_path()];
        persistent.extend(root_device.as_deref());
        persistent.extend(docker_device.as_deref());
        plan_from_setup(binding, &persistent)?
    } else {
        require_persisted_workspace_plan(load_workspace_plan()?)?
    };
    if hosted.is_some() {
        let labels =
            hosted_oci::read_disk_oci_config(Path::new(crate::image_disk::IMAGE_DISK_MOUNT))
                .ok()
                .and_then(|bytes| hosted_oci::extract_oci_labels(&bytes));
        systemd_init::configure_hosted_workspace_init(
            Path::new(root_lower_path()),
            labels.as_ref(),
        );
    } else {
        systemd_init::configure_local_workspace_init(Path::new(root_lower_path()))?;
    }
    let plan = with_boot_selection(plan, &seed)?;
    create_dir(Path::new("/run/codewire"), 0o700)?;
    persist_active_workspace_plan(&plan)?;
    record_boot_stage("workspace-plan-ready")?;
    normalize_initial_persistent_ownership(&plan)?;
    prepare_codex_projection(&plan, &seed)?;
    record_boot_stage("ownership-ready")?;
    prepare_install_state()?;
    let poweroff = prepare_container_control(&seed, &plan.identity)?;
    prepare_gh_projection(&plan.identity, &seed)?;
    prepare_docker_runtime(&seed, &plan.identity)?;
    record_boot_stage("container-control-ready")?;
    let mut network = match spawn_boot_network() {
        Ok(network) => network,
        Err(error) => {
            record_network_agent_failure(NETWORK_AGENT_GENERIC_FAILURE_STAGE)?;
            return Err(error);
        }
    };
    // Local VMs fail closed when Docker was requested on an image without
    // Docker tooling. Hosted `standard` Pods attach a Docker data disk for all
    // VMs, so custom OCI images without Docker binaries skip guest `dockerd`
    // and stay non-root unless systemd is active (#8585).
    let docker_active = match decide_docker_activation(
        seed.docker_data_disk(),
        hosted.is_some(),
        Path::new(root_lower_path()),
    ) {
        DockerActivation::Disabled => false,
        DockerActivation::Active => true,
        DockerActivation::SkippedMissingTooling => {
            eprintln!(
                "codewire guest: skipping guest dockerd (dockerd or xtables-nft-multi not present in workspace image)"
            );
            false
        }
        DockerActivation::MissingToolingError => {
            record_boot_stage("workspace-docker-tooling-missing")?;
            bail!("Docker is enabled but the workspace image has no dockerd or xtables-nft-multi");
        }
    };
    let allow_root = allow_workspace_root(docker_active, systemd_init::active());
    prepare_workspace_generation(&plan, allow_root)?;
    if hosted.is_some() {
        hosted_oci::ensure_hosted_passwd_group(Path::new(ROOT_MERGED_PATH), &plan.identity)?;
    }
    egress_trust::publish(&seed, Path::new(ROOT_MERGED_PATH))?;
    record_boot_stage("root-generation-ready")?;
    let vm_only = match mount_direct_shares(&seed, &plan.identity) {
        Ok(vm_only) => vm_only,
        Err(error) => {
            record_boot_stage("workspace-direct-share-failed")?;
            return Err(error);
        }
    };
    if let Err(error) = expose_persistent_layout(&plan) {
        record_boot_stage("workspace-layout-failed")?;
        return Err(error);
    }
    ssh_known_hosts::seed_ssh_known_hosts(
        &plan.identity,
        seed.managed_credential_clients(),
        &plan.ssh_known_hosts,
    );
    if let Err(error) = mount_skill_snapshots(&seed, &plan) {
        record_boot_stage("workspace-skills-failed")?;
        return Err(error);
    }
    if docker_active && let Err(error) = prepare_docker_root(&plan) {
        record_boot_stage("workspace-docker-root-failed")?;
        return Err(error);
    }
    record_boot_stage("persistent-layout-ready")?;
    if let Err(error) = network.wait_for_host() {
        record_network_agent_failure(NETWORK_AGENT_HOST_FAILURE_STAGE)?;
        return Err(error);
    }
    checkpoint::set_network_rekey_target(network.pid()?)?;
    let mut docker = if docker_active {
        Some(start_docker_daemon(plan.identity.gid)?)
    } else {
        None
    };
    // The broker transport must exist before install/image/startup can ask the
    // final child launcher for a projection. Terminal progress remains after
    // all of that startup and the durable install acknowledgement.
    if let Some(hosted) = &hosted {
        hosted.prepare(&plan, allow_root)?;
    } else {
        hosted::api_relay::start_local(plan.identity.uid, plan.identity.gid)?;
    }
    // Publish the OCI bundle config after `hosted.prepare` so mounted
    // persistent volumes (`CWVOL0..CWVOL3`) are included in container mounts.
    publish_workspace_oci_config(&plan, allow_root, cw_runtime_catalog.is_some())?;
    systemd_init::prepare_for_boot(hosted.is_some(), allow_root, hosted::confidential())?;
    let mut daemon = DaemonStartGuard(Some(spawn_daemon()?));
    let mut workspace = spawn_workspace_container(
        &plan,
        seed.environment_projection_sha256().is_some(),
        allow_root,
        Some(daemon.0.as_mut().expect("daemon start child is present")),
    )?;
    record_boot_stage("workspace-running")?;
    let network = network.into_child()?;
    // A resume from a VM checkpoint re-keys both before the workload thaws.
    checkpoint::set_rekey_targets(
        daemon
            .0
            .as_ref()
            .expect("daemon start child is present")
            .id(),
        network.id(),
    )?;

    if hosted.is_some() {
        hosted::wait_until_ready(&plan.identity, &mut workspace)?;
    } else if systemd_init::active() {
        systemd_init::wait_for_local_user_manager(plan.identity.uid, &mut workspace)?;
    }
    if let Some(docker) = docker.as_mut() {
        wait_for_docker_ready(docker, plan.identity.gid)?;
    }
    record_boot_stage("daemon-started")?;
    let daemon = daemon.0.take().expect("daemon start child is present");
    supervise_guest(Some(daemon), workspace, network, docker, poweroff, vm_only)
}

fn require_persisted_workspace_plan(plan: Option<WorkspacePlan>) -> Result<WorkspacePlan> {
    let plan = plan.ok_or_else(|| {
        anyhow::anyhow!(
            "guest boot has neither an OCI setup binding nor an exact persisted workspace plan"
        )
    })?;
    plan.require_ordinary()
        .context("persisted workspace plan must not contain active client state")?;
    Ok(plan)
}

fn ensure_local_daemon_permitted(cmdline: &str) -> Result<()> {
    ensure!(
        !confidential::is_confidential_cmdline(cmdline),
        "local vsock guest daemon is forbidden in confidential SEV-SNP boots"
    );
    Ok(())
}

pub async fn run_daemon() -> Result<()> {
    ensure!(
        std::env::vars_os().next().is_none(),
        "guest daemon refuses an ambient environment"
    );
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    ensure_local_daemon_permitted(&cmdline)?;
    let recent_log = daemon_log::install()?;
    let seed = read_seed_from_discovered_disk()?;
    let plan = load_active_workspace_plan()?;
    // The environment's own live mounts below /workspace: file requests
    // resolve beneath them from their own roots (#4102).
    // Each with its mount ID now, so a file request reaches only that mount.
    let shares = load_direct_share_plan(&seed)?;
    let has_shares = shares
        .as_ref()
        .is_some_and(|shares| !shares.mounts().is_empty());
    let mount_roots = codewire_daemon::files::declared_mounts(
        shares
            .map(|shares| {
                shares
                    .mounts()
                    .iter()
                    .map(|share| PathBuf::from(share.destination()))
                    .filter(|destination| destination != Path::new(WORKSPACE_PATH))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
    );
    let has_cw_runtime = seed.cw_runtime_catalog_sha256().is_some();
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, seed.daemon_vsock_port()))
        .with_context(|| {
            format!(
                "bind guest daemon AF_VSOCK port {}",
                seed.daemon_vsock_port()
            )
        })?;

    let config = codewire_daemon::Config {
        // The injected transport owns the listener; this value is never used
        // to bind TCP and intentionally contains no host address.
        listen_addr: format!("vsock:any:{}", seed.daemon_vsock_port()),
        workspace_root: PathBuf::from(WORKSPACE_PATH),
        home_root: PathBuf::from(&plan.identity.home),
        mount_roots,
        file_roots: Vec::new(),
        auth_token: codewire_daemon::DaemonAuthToken::new(seed.auth_token())
            .context("validate guest daemon auth token")?,
        managed_credential_clients: seed.managed_credential_clients(),
        interception: interception::from_seed(&seed),
        process_execution: workload_execution::workload_execution(
            &seed,
            &plan,
            has_cw_runtime,
            systemd_init::local_marker_present(),
        ),
        host: None,
        launch_projection: seed.environment_projection_sha256().map(|selection| {
            codewire_daemon::LaunchProjectionConfig {
                selection_sha256: selection.as_bytes(),
                native: None,
            }
        }),
        credential_bridge: Some(codewire_daemon::CredentialBridgeConfig {
            transport: codewire_daemon::CredentialBridgeTransport::Local,
            environment_id: seed.vm_id(),
            environment_generation: seed.generation(),
            ingress_socket: PathBuf::from(CREDENTIAL_INGRESS_SOCKET),
            ingress_uid: plan.identity.uid,
            ingress_gid: plan.identity.gid,
        }),
        session_working_dir: None,
        sandbox_server_url: seed.sandbox_server_url().map(str::to_owned),
        cache_env: Vec::new(),
    };

    // While Codex is selected the guest daemon also keeps Codex's own ChatGPT
    // login in the native Codex home, on the workload user's behalf: the one
    // listed direct delivery exception (docs/dev/SECRETS-AND-CREDENTIALS.md,
    // "Direct delivery exceptions").
    let workload = codewire_daemon::codex_home::FileOwner {
        uid: plan.identity.uid,
        gid: plan.identity.gid,
    };
    let codex_home =
        codewire_daemon::codex_home::CodexHome::native(PERSISTENT_CODEX_HOME_PATH, workload);
    let claude_home = codewire_daemon::claude_home::ClaudeHome::new(
        &plan.identity.home,
        Path::new(WORKSPACE_PATH),
    )
    .for_owner(workload);
    let antigravity_home =
        codewire_daemon::antigravity_home::AntigravityHome::new(&plan.identity.home)
            .for_owner(workload);
    // A state disk carried into another environment may hold the source's
    // delivered logins, which an active writer would keep until they lapse.
    // The first boot as a new environment clears all of them before any writer
    // or workload runs.
    clear_logins_on_environment_change(
        Path::new(LOGIN_ENVIRONMENT_PATH),
        seed.vm_id(),
        &codex_home,
        &claude_home,
        &antigravity_home,
    );
    // As a hosted daemon does before it listens: while the Anthropic client is
    // selected, Claude Code's onboarding is marked complete and the workspace
    // trusted, so it starts on the managed credential without its login
    // picker; unless the sign-in form is selected, or whenever this boot
    // intercepts, Codewire's Claude login is removed before the workload
    // starts. Here for the workload user.
    claude_home.prepare(
        config.managed_credential_clients,
        config.interception.is_some(),
    );
    antigravity_home.prepare(Path::new(WORKSPACE_PATH));
    codewire_daemon::login_cleanup::clear_codex_login_when_intercepting(
        &codex_home,
        config.interception.is_some(),
    );
    let _metrics_sampler = codewire_daemon::metrics::spawn_sampler(PathBuf::from(WORKSPACE_PATH));
    // A share's files can belong to someone other than the workload user, so
    // the workload user's Git trusts the shares' repositories (#5478). It runs
    // as that user once the workspace container does, and never blocks the
    // boot; a VM without a share leaves Git's configuration alone.
    if has_shares {
        let config = config.clone();
        tokio::spawn(async move {
            codewire_daemon::shared_repositories::trust_shared_repositories(&config).await;
        });
    }
    let publisher_cell: Arc<
        tokio::sync::OnceCell<Arc<std::sync::Mutex<crate::cw_runtime_publisher::RuntimeCache>>>,
    > = Arc::new(tokio::sync::OnceCell::new());
    // PID 1 signals a resume from a VM checkpoint once it has reseeded and
    // the runner has written the restored boot's seed.
    let (rotation, rotations) = codewire_daemon::auth_rotation::rotation_channel();
    let mut resumes =
        signal(SignalKind::user_defined1()).context("listen for checkpoint resume signals")?;
    let rekeys = {
        let codex_home = codex_home.clone();
        let publisher_cell = publisher_cell.clone();
        let seed_for_rekey = seed.clone();
        async move {
            while resumes.recv().await.is_some() {
                let publisher = if has_cw_runtime {
                    match publisher_cell
                        .get_or_try_init(|| init_daemon_runtime_publisher(seed_for_rekey.clone()))
                        .await
                    {
                        Ok(cache) => Some(cache.clone()),
                        Err(error) => {
                            eprintln!(
                                "codewire guest: daemon runtime publisher init failed: {error:#}"
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };
                if let Err(error) = rekey_daemon(
                    &rotation,
                    &codex_home,
                    &claude_home,
                    &antigravity_home,
                    publisher.as_ref(),
                )
                .await
                {
                    // PID 1 times out waiting for the acknowledgement, and
                    // the runner kills the restored VM before it thaws.
                    eprintln!("codewire guest: daemon re-key failed: {error:#}");
                }
            }
        }
    };
    let local_identity = Some(codewire_daemon::LocalIdentityConfig {
        socket_path: PathBuf::from(LOCAL_IDENTITY_RUN_PATH).join("identity.sock"),
        files_dir: PathBuf::from(LOCAL_IDENTITY_RUN_PATH).join("identity"),
        owner: Some(workload),
    });
    let daemon = codewire_daemon::serve_native_grpc_with_incoming(
        config,
        codex_home,
        Some(rotations),
        recent_log,
        local_identity,
        HostOnlyIncoming::new(listener.incoming()),
        shutdown_signal(),
    );
    let daemon = async move {
        tokio::select! {
            result = daemon => result,
            () = rekeys => bail!("checkpoint resume signals stopped"),
        }
    };
    if let Some(expected_catalog) = seed.cw_runtime_catalog_sha256() {
        let binding = crate::cw_runtime_live::RuntimeBinding {
            environment_id: seed.vm_id(),
            generation: seed.generation(),
            bootstrap_catalog_sha256: expected_catalog.to_string(),
        };
        let bootstrap_catalog = if Path::new(crate::cw_runtime_live::LIVE_RUNTIME_VIEW)
            .join("selection.json")
            .symlink_metadata()
            .is_ok()
        {
            None
        } else {
            validate_cw_runtime_catalog(Some(expected_catalog), false)?
        };
        let seed_for_init = seed.clone();
        let serve_publisher = crate::cw_runtime_publisher::serve_deferred(
            binding,
            bootstrap_catalog,
            publisher_cell,
            move || init_daemon_runtime_publisher(seed_for_init.clone()),
        );
        tokio::select! {
            result = daemon => {
                result.context("serve authenticated guest daemon over AF_VSOCK")?;
                // Exit promptly on clean SIGTERM shutdown rather than waiting
                // for Tokio's blocking pool if a background Gen 1 cw-runtime
                // copy/seal task is still running.
                std::process::exit(0);
            }
            result = serve_publisher => {
                result.context("serve trusted runtime publisher")?;
                bail!("trusted runtime publisher exited")
            }
        }
    } else {
        daemon
            .await
            .context("serve authenticated guest daemon over AF_VSOCK")
    }
}

async fn init_daemon_runtime_publisher(
    seed: Seed,
) -> Result<Arc<std::sync::Mutex<crate::cw_runtime_publisher::RuntimeCache>>> {
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match initialize_live_cw_runtime(&seed, None) {
                Ok(Some(cache)) => return Ok(Arc::new(std::sync::Mutex::new(cache))),
                Ok(None) => bail!("missing bound cw runtime publisher"),
                Err(error)
                    if error
                        .to_string()
                        .contains("runtime publisher is already active")
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .context("join runtime publisher initialization task")?
}

/// Moves the daemon to the restored boot's identity in the seed: its token
/// and credential bridge identity, the runtime publisher's binding and, on a
/// fork, the delivered sign-ins, which the fork's own authority delivers
/// again. Acknowledges to PID 1 last.
async fn rekey_daemon(
    rotation: &codewire_daemon::auth_rotation::AuthRotation,
    codex_home: &codewire_daemon::codex_home::CodexHome,
    claude_home: &codewire_daemon::claude_home::ClaudeHome,
    antigravity_home: &codewire_daemon::antigravity_home::AntigravityHome,
    publisher: Option<&Arc<std::sync::Mutex<crate::cw_runtime_publisher::RuntimeCache>>>,
) -> Result<()> {
    let seed = tokio::task::spawn_blocking(checkpoint::read_seed_direct)
        .await
        .context("reread the seed")??;
    rotation
        .rotate(codewire_daemon::auth_rotation::RotatedIdentity {
            token: codewire_daemon::DaemonAuthToken::new(seed.auth_token())
                .context("validate the restored daemon token")?,
            environment_id: seed.vm_id(),
            environment_generation: seed.generation(),
        })
        .await
        .context("rotate the daemon's authority")?;
    let removed = sync_login_environment(Path::new(LOGIN_ENVIRONMENT_PATH), seed.vm_id(), || {
        codewire_daemon::login_cleanup::clear_logins(codex_home, claude_home).and(
            codewire_daemon::login_cleanup::clear_antigravity_login(antigravity_home),
        )
    })?;
    if let Some(publisher) = publisher {
        publisher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rebind(seed.vm_id(), seed.generation())
            .context("rebind the runtime publisher")?;
    }
    checkpoint::acknowledge_rekey(checkpoint::DAEMON_REKEY, &seed, removed)
}

fn initialize_live_cw_runtime_measured(
    seed: &Seed,
    expected: Sha256Value,
    catalog: &CwRuntimeCatalog,
) -> Result<Option<crate::cw_runtime_publisher::RuntimeCache>> {
    let binding = crate::cw_runtime_live::RuntimeBinding {
        environment_id: seed.vm_id(),
        generation: seed.generation(),
        bootstrap_catalog_sha256: expected.to_string(),
    };
    crate::cw_runtime_publisher::RuntimeCache::initialize_hosted(
        binding,
        catalog,
        Path::new(CW_RUNTIME_SOURCE),
        Path::new(INIT_PATH),
        None,
    )
    .map(Some)
}

/// Finishes booting a confidential SEV-SNP hosted workspace after `CWCONFWS`
/// is mounted at `/state`, `dm-verity` `CWIMAGE1` is mounted at `/image`,
/// measured `CWRUNTM1` is published, and `hosted::start_confidential` is
/// listening (`For #76`). Trim, checkpointing, direct shares, local
/// host-authenticated `AF_VSOCK` daemon, untrusted `CWSEED1` policy inputs
/// (`docker_data_disk`, `allow_root`, managed credential clients, egress CA),
/// and host snapshot/restore hooks remain strictly disabled.
fn finish_confidential_hosted_boot(
    seed: &Seed,
    plan: WorkspacePlan,
    hosted: Arc<hosted::HostedState>,
    network: GuestNetworkAgent,
) -> Result<()> {
    // Strip unmeasured CWSEED1 down to vsock framing metadata only and never
    // apply untrusted CA roots, credential interception, or client projections
    // in confidential SEV-SNP guests.
    let framing_seed = confidential::validate_and_strip_confidential_seed(seed)?;
    create_dir(Path::new("/run/codewire"), 0o700)?;
    persist_active_workspace_plan(&plan)?;
    record_boot_stage("workspace-plan-ready")?;
    normalize_initial_persistent_ownership(&plan)?;
    prepare_codex_projection_at(
        Path::new(PERSISTENT_CODEX_HOME_PATH),
        &plan,
        codewire_access::ManagedCredentialClients::default(),
        None,
    )?;
    record_boot_stage("ownership-ready")?;
    prepare_install_state()?;
    let poweroff = prepare_container_control(&framing_seed, &plan.identity)?;
    gh_projection::prepare_gh_projection_at(
        Path::new(CONTAINER_GH_CONFIG_PATH),
        &plan.identity,
        codewire_access::ManagedCredentialClients::default(),
        None,
    )?;
    let docker_active = confidential_docker_activation(framing_seed.docker_data_disk());
    prepare_docker_runtime_with_enabled(docker_active, &plan.identity)?;
    record_boot_stage("container-control-ready")?;
    let allow_root = allow_workspace_root(docker_active, systemd_init::active());
    prepare_workspace_generation(&plan, allow_root)?;
    hosted_oci::ensure_hosted_passwd_group(Path::new(ROOT_MERGED_PATH), &plan.identity)?;
    record_boot_stage("root-generation-ready")?;
    if let Err(error) = expose_persistent_layout(&plan) {
        record_boot_stage("workspace-layout-failed")?;
        return Err(error);
    }
    ssh_known_hosts::seed_ssh_known_hosts(
        &plan.identity,
        codewire_access::ManagedCredentialClients::default(),
        &plan.ssh_known_hosts,
    );
    record_boot_stage("persistent-layout-ready")?;
    hosted.prepare(&plan, allow_root)?;
    publish_workspace_oci_config(&plan, allow_root, true)?;
    systemd_init::prepare_for_boot(true, allow_root, true)?;
    zram::configure_default();
    let mut workspace = spawn_workspace_container(&plan, false, allow_root, None)?;
    record_boot_stage("workspace-running")?;
    let network = network.into_child()?;
    hosted::wait_until_ready(&plan.identity, &mut workspace)?;
    record_boot_stage("daemon-started")?;
    supervise_guest(None, workspace, network, None, poweroff, None)
}

/// Confidential SEV-SNP boots ignore untrusted `CWSEED1` `docker_data_disk` so
/// the host can never elevate `allow_root` or weaken seccomp/capabilities.
fn confidential_docker_activation(_untrusted_seed_docker_data_disk: bool) -> bool {
    false
}

fn initialize_live_cw_runtime(
    seed: &Seed,
    validated_catalog: Option<&CwRuntimeCatalog>,
) -> Result<Option<crate::cw_runtime_publisher::RuntimeCache>> {
    let Some(expected) = seed.cw_runtime_catalog_sha256() else {
        return Ok(None);
    };
    let owned_catalog;
    let catalog = match validated_catalog {
        Some(catalog) => catalog,
        None => {
            owned_catalog = validate_cw_runtime_catalog(Some(expected), false)?
                .context("missing bound cw bootstrap")?;
            &owned_catalog
        }
    };
    let binding = crate::cw_runtime_live::RuntimeBinding {
        environment_id: seed.vm_id(),
        generation: seed.generation(),
        bootstrap_catalog_sha256: expected.to_string(),
    };
    let moved_from = seed
        .cw_runtime_moved_from_sha256()
        .map(|catalog| catalog.to_string());
    if seed.hosted() {
        crate::cw_runtime_publisher::RuntimeCache::initialize_hosted(
            binding,
            catalog,
            Path::new(CW_RUNTIME_SOURCE),
            Path::new(INIT_PATH),
            moved_from.as_deref(),
        )
    } else {
        crate::cw_runtime_publisher::RuntimeCache::initialize(
            binding,
            catalog,
            Path::new(CW_RUNTIME_SOURCE),
            Path::new(INIT_PATH),
            moved_from.as_deref(),
        )
    }
    .map(Some)
}

/// Trusted guest-side end of the raw-IP seam. This process is created by PID
/// 1 inside a fresh network namespace, configures exactly one TUN, drops every
/// capability, and then accepts only authenticated host-CID sessions.
pub async fn run_network_agent() -> Result<()> {
    ensure!(
        unsafe { libc::getpid() } != 1,
        "guest network agent must not be PID 1"
    );
    ensure!(
        std::env::vars_os().next().is_none(),
        "guest network agent refuses an ambient environment"
    );
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == -1 {
        record_boot_stage("workspace-net-caps-failed")?;
        return Err(io::Error::last_os_error()).context("confine guest network agent state");
    }

    let mut readiness = network_agent_readiness_stream().inspect_err(|_| {
        let _ = record_boot_stage("workspace-net-ready-failed");
    })?;
    let seed = network_agent_startup(
        read_seed_from_discovered_disk(),
        "workspace-net-seed-failed",
    )?;
    let mut vm_id = seed.vm_id();
    let mut generation = seed.generation();
    let mut key = network_agent_startup(
        NetworkKey::derive(seed.auth_token(), vm_id, generation)
            .context("derive guest network session key"),
        "workspace-net-seed-failed",
    )?;
    // PID 1 signals a resume from a VM checkpoint: the restored boot's host
    // worker authenticates with the key of the seed the runner wrote for it.
    let mut resumes = network_agent_startup(
        signal(SignalKind::user_defined1()).context("listen for checkpoint resume signals"),
        "workspace-net-async-failed",
    )?;
    let tun_descriptor = open_and_configure_tun(hosted::network_interface(&seed))?;
    // RUSTSEC-2026-0386: an owned `OwnedFd` is outside `AsyncFd::new`'s unsound case; `register` migration is #3249.
    #[allow(deprecated)]
    let registered = AsyncFd::new(tun_descriptor);
    let tun = Arc::new(network_agent_startup(
        registered.context("register guest TUN with the async runtime"),
        "workspace-net-async-failed",
    )?);
    let listener = network_agent_startup(
        VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, GUEST_NETWORK_VSOCK_PORT))
            .context("bind guest network AF_VSOCK port"),
        "workspace-net-vsock-failed",
    )?;
    network_agent_startup(
        clear_process_capabilities().context("drop guest network agent capabilities"),
        "workspace-net-caps-failed",
    )?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1 {
        record_boot_stage("workspace-net-caps-failed")?;
        return Err(io::Error::last_os_error()).context("confine guest network agent privileges");
    }

    network_agent_startup(
        publish_network_agent_message(&mut readiness, NETWORK_AGENT_READY),
        "workspace-net-publish-failed",
    )?;
    let mut readiness = Some(readiness);
    record_network_status("network-listening")?;

    loop {
        tokio::select! {
            packet = codewire_network_session::guest::read_tun_packet(&tun, codewire_network_session::SessionLimits::LOCAL.packet_bound()) => {
                // With no authenticated host, consuming and discarding the
                // bounded packet is the fail-closed path. It also prevents a
                // later worker from receiving pre-authentication traffic.
                let _ = packet?;
            }
            Some(()) = resumes.recv() => network_rekey::rekey(&mut vm_id, &mut generation, &mut key),
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("accept guest network AF_VSOCK session")?;
                if peer.cid() != VMADDR_CID_HOST {
                    record_network_status("network-peer-rejected")?;
                    record_boot_stage("workspace-net-peer-failed")?;
                    bail!("guest network peer is not the host CID");
                }
                let authenticated = tokio::time::timeout(
                    NETWORK_HANDSHAKE_TIMEOUT,
                    codewire_network_session::guest::authenticate_guest(stream, &key, vm_id, generation),
                )
                .await;
                let (stream, session) = match authenticated {
                    // A local VM's egress CA rides in its seed, never in the
                    // session, so its host's first frame says none.
                    Ok(Ok(codewire_network_session::guest::GuestSession {
                        stream,
                        session,
                        egress_trust: codewire_network_session::EgressTrust::None,
                    })) => (stream, session),
                    Ok(Ok(_)) => {
                        let error = GuestHandshakeError::AuthenticateEgressTrust;
                        record_network_status(handshake_status(error))?;
                        record_boot_stage(handshake_failure_stage(error))?;
                        bail!("guest network host offered an egress CA over the session");
                    }
                    Ok(Err(error)) => {
                        record_network_status(handshake_status(error))?;
                        record_boot_stage(handshake_failure_stage(error))?;
                        bail!("guest network authentication failed");
                    }
                    Err(_) => {
                        record_network_status("network-handshake-timeout")?;
                        record_boot_stage("workspace-net-handshake-timeout")?;
                        bail!("guest network authentication timed out");
                    }
                };
                record_network_status("network-authenticated")?;
                if let Some(mut channel) = readiness.take() {
                    publish_network_agent_message(&mut channel, NETWORK_AGENT_HOST_READY)?;
                }
                // A lost or malformed worker session never opens another
                // route. Return to the host-only accept loop and drain/drop
                // packets until a fresh authenticated worker arrives. A
                // restored guest's session is the captured boot's, whose
                // worker is gone: on a Mac it stays open, so a re-key ends
                // it instead of waiting for it (#4654).
                let bridged = codewire_network_session::guest::bridge_guest(stream, session, Arc::clone(&tun), NETWORK_MTU);
                tokio::select! {
                    result = bridged => if result.is_err() { record_network_status("network-session-failed")?; },
                    Some(()) = resumes.recv() => network_rekey::rekey(&mut vm_id, &mut generation, &mut key),
                }
            }
        }
    }
}

fn open_and_configure_tun(interface: &str) -> Result<OwnedFd> {
    let descriptor = match crate::tun::open(interface) {
        Ok(descriptor) => descriptor,
        Err(error) => {
            record_boot_stage(match error {
                crate::tun::TunError::Open(_) => "workspace-net-tun-open-failed",
                _ => "workspace-net-tun-attach-failed",
            })?;
            return Err(error).context("attach guest TUN interface");
        }
    };

    for (arguments, failure_stage) in [
        (
            vec!["ip", "link", "set", "dev", "lo", "up"],
            "workspace-net-loopback-failed",
        ),
        (
            vec!["ip", "link", "set", "dev", interface, "mtu", "1500", "up"],
            "workspace-net-link-failed",
        ),
        (
            vec!["ip", "addr", "add", hosted::eth0().0, "dev", interface],
            "workspace-net-address-failed",
        ),
        (
            vec![
                "ip",
                "route",
                "add",
                "default",
                "via",
                hosted::eth0().1,
                "dev",
                interface,
            ],
            "workspace-net-route-failed",
        ),
    ] {
        network_agent_startup(run_fixed_busybox(&arguments), failure_stage)?;
    }
    for path in [
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "/proc/sys/net/ipv6/conf/default/disable_ipv6",
        "/proc/sys/net/ipv6/conf/lo/disable_ipv6",
        format!("/proc/sys/net/ipv6/conf/{interface}/disable_ipv6").as_str(),
    ] {
        network_agent_startup(
            write_proc_value(Path::new(path), b"1\n"),
            "workspace-net-ipv-six-failed",
        )?;
    }
    network_agent_startup(
        verify_boot_topology(interface),
        "workspace-net-topology-failed",
    )?;
    Ok(descriptor)
}

fn network_agent_startup<T>(result: Result<T>, failure_stage: &'static str) -> Result<T> {
    debug_assert!(NETWORK_AGENT_FAILURE_STAGES.contains(&failure_stage));
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            record_boot_stage(failure_stage)?;
            Err(error)
        }
    }
}

fn run_fixed_busybox(arguments: &[&str]) -> Result<()> {
    let status = Command::new("/bin/busybox")
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("configure isolated guest TUN")?;
    ensure!(status.success(), "isolated guest TUN configuration failed");
    Ok(())
}

fn write_proc_value(path: &Path, value: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("open kernel network setting {}", path.display()))?;
    file.write_all(value)
        .with_context(|| format!("write kernel network setting {}", path.display()))
}

fn network_agent_readiness_stream() -> Result<UnixStream> {
    let flags = unsafe { libc::fcntl(NETWORK_AGENT_READY_FD, libc::F_GETFD) };
    ensure!(flags != -1, "guest network readiness descriptor is absent");
    if unsafe {
        libc::fcntl(
            NETWORK_AGENT_READY_FD,
            libc::F_SETFD,
            flags | libc::FD_CLOEXEC,
        )
    } == -1
    {
        return Err(io::Error::last_os_error()).context("confine guest network readiness channel");
    }
    let stream = unsafe { UnixStream::from_raw_fd(NETWORK_AGENT_READY_FD) };
    let stat = rustix::fs::fstat(&stream).context("inspect guest network readiness channel")?;
    ensure!(
        RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Socket,
        "guest network readiness descriptor is not a socket"
    );
    Ok(stream)
}

fn publish_network_agent_message(stream: &mut UnixStream, message: &[u8]) -> Result<()> {
    stream
        .write_all(message)
        .context("publish guest network readiness")?;
    stream.flush().context("flush guest network readiness")
}

struct HostOnlyIncoming {
    incoming: Incoming,
}

impl HostOnlyIncoming {
    fn new(incoming: Incoming) -> Self {
        Self { incoming }
    }
}

fn is_host_cid(cid: u32) -> bool {
    cid == VMADDR_CID_HOST
}

impl Stream for HostOnlyIncoming {
    type Item = io::Result<VsockStream>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        let mut rejected = 0;
        loop {
            match Pin::new(&mut self.incoming).poll_next(context) {
                Poll::Ready(Some(Ok(stream))) => match stream.peer_addr() {
                    Ok(peer) if is_host_cid(peer.cid()) => {
                        return Poll::Ready(Some(Ok(stream)));
                    }
                    Ok(_) | Err(_) => {
                        // Guest-local processes are hostile. Drop their
                        // transport without surfacing an error that would stop
                        // the authenticated host listener.
                        if rejected_connection_requires_yield(&mut rejected, context) {
                            return Poll::Pending;
                        }
                    }
                },
                other => return other,
            }
        }
    }
}

fn rejected_connection_requires_yield(rejected: &mut usize, context: &mut TaskContext<'_>) -> bool {
    *rejected += 1;
    if *rejected < HOST_ONLY_REJECTION_BUDGET {
        return false;
    }

    // A guest-local connect flood must not monopolize the Tokio worker that
    // also carries authenticated host control. The listener remains readable,
    // so arrange another poll after yielding to peer tasks.
    context.waker().wake_by_ref();
    true
}

pub fn run_identity() -> Result<()> {
    let identity = read_guest_identity()?;
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{IDENTITY_MARKER} vm_id={} generation={}",
        identity.vm_id, identity.generation
    )?;
    stdout.flush()?;
    Ok(())
}

pub fn run_write_nonce(nonce: &OsStr) -> Result<()> {
    let _ = read_guest_identity()?;
    let nonce = validate_nonce(nonce)?;
    write_durable(probe_nonce_path(), nonce.as_bytes(), 0o600).context("persist guest nonce")?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{NONCE_MARKER} written")?;
    stdout.flush()?;
    Ok(())
}

pub fn run_read_nonce() -> Result<()> {
    let _ = read_guest_identity()?;
    let nonce = read_nonce(probe_nonce_path())?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{NONCE_MARKER} {nonce}")?;
    stdout.flush()?;
    Ok(())
}

pub fn run_poweroff() -> Result<()> {
    let identity = read_guest_identity()?;
    let container = Path::new(CONTAINER_IDENTITY_DESTINATION).is_file();
    ensure_init_is_expected(container)?;
    let marker = format!(
        "{POWEROFF_MARKER} vm_id={} generation={}\n",
        identity.vm_id, identity.generation
    );
    let mut operations = RealPoweroffOperations {
        marker,
        marker_path: if container {
            PathBuf::from(CONTAINER_POWEROFF_MARKER_PATH)
        } else {
            PathBuf::from(POWEROFF_MARKER_PATH)
        },
        target: if container {
            PoweroffTarget::Socket(PathBuf::from(CONTAINER_POWEROFF_DESTINATION))
        } else {
            PoweroffTarget::SignalGuestInit
        },
    };
    request_poweroff(&mut operations)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GuestIdentity {
    vm_id: uuid::Uuid,
    generation: u64,
}

impl GuestIdentity {
    fn from_seed(seed: &Seed) -> Self {
        Self {
            vm_id: seed.vm_id(),
            generation: seed.generation(),
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            !self.vm_id.is_nil() && self.generation > 0,
            "guest identity metadata is invalid"
        );
        Ok(())
    }

    fn machine_id(&self) -> String {
        format!("{}\n", self.vm_id.simple())
    }
}

fn read_guest_identity() -> Result<GuestIdentity> {
    let container_identity = Path::new(CONTAINER_IDENTITY_DESTINATION);
    if container_identity.is_file() {
        let bytes = read_bounded(container_identity, 4097)
            .context("read container guest identity metadata")?;
        ensure!(bytes.len() <= 4096, "guest identity metadata is too large");
        let identity: GuestIdentity =
            serde_json::from_slice(&bytes).context("decode guest identity metadata")?;
        identity.validate()?;
        return Ok(identity);
    }
    Ok(GuestIdentity::from_seed(&read_seed_from_discovered_disk()?))
}

fn probe_nonce_path() -> &'static Path {
    if Path::new(CONTAINER_IDENTITY_DESTINATION).is_file() {
        Path::new(CONTAINER_NONCE_PATH)
    } else {
        Path::new(NONCE_PATH)
    }
}

/// Execute a session through the sealed runc binary without placing the OCI
/// process environment on argv or in this helper's environment. The daemon
/// writes the specification only beneath owner-private tmpfs; this helper
/// opens and unlinks it before handing an inherited descriptor to runc.
pub fn run_runc_exec(container_id: &OsStr, process_spec: &Path) -> Result<()> {
    ensure!(
        unsafe { libc::getpid() } != 1,
        "runc session helper must not be PID 1"
    );
    let helper_environment = std::env::vars_os().collect::<Vec<_>>();
    ensure!(
        runc_helper_environment_is_admitted(&helper_environment),
        "runc session helper refuses an ambient environment"
    );
    ensure!(
        unsafe { libc::clearenv() } == 0,
        "runc session helper could not clear its environment"
    );
    ensure!(
        container_id.as_bytes() == WORKSPACE_CONTAINER_ID.as_bytes(),
        "runc session container ID is invalid"
    );
    validate_runc_process_path(process_spec)?;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let process = options
        .open(process_spec)
        .context("open private runc process specification")?;
    let metadata = process
        .metadata()
        .context("inspect private runc process specification")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.nlink() == 1
            && (1..=RUNC_PROCESS_SPEC_LIMIT).contains(&metadata.len()),
        "runc process specification is not an admitted private file"
    );
    fs::remove_file(process_spec).context("unlink private runc process specification")?;

    // Keep the process JSON away from FD 3, the sole descriptor preserved
    // into a projected workspace-exec. Open the rendezvous only here, after
    // portable-pty has performed its close-fds pre-exec cleanup.
    let duplicate = unsafe { libc::fcntl(process.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
    ensure!(duplicate >= 4, "duplicate runc process descriptor");
    let process = {
        drop(process);
        unsafe { File::from_raw_fd(duplicate) }
    };
    let socket_path = process_spec.with_extension("sock");
    let projection_channel = match fs::symlink_metadata(&socket_path) {
        Ok(_) => Some(
            codewire_workload_secrets::launcher::connect_to_parent(&socket_path)
                .context("connect private environment launcher")?,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect private environment launcher"),
    };
    if let Some(channel) = &projection_channel {
        let source = channel.as_raw_fd();
        if source != 3 && unsafe { libc::dup2(source, 3) } == -1 {
            return Err(io::Error::last_os_error()).context("inherit environment launcher channel");
        }
        if unsafe { libc::fcntl(3, libc::F_SETFD, 0) } == -1 {
            return Err(io::Error::last_os_error()).context("inherit environment launcher channel");
        }
    }
    let descriptor = process.as_raw_fd();
    ensure!(
        descriptor > libc::STDERR_FILENO,
        "runc process descriptor is invalid"
    );
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, 0) } == -1 {
        return Err(io::Error::last_os_error()).context("inherit runc process descriptor");
    }
    let descriptor_path = format!("/proc/self/fd/{descriptor}");
    let mut arguments = vec![
        RUNC_PATH,
        "--root",
        RUNC_STATE_PATH,
        "exec",
        "--process",
        descriptor_path.as_str(),
    ];
    if projection_channel.is_some() {
        arguments.extend(["--preserve-fds", "1"]);
    }
    arguments.push(WORKSPACE_CONTAINER_ID);
    let arguments = arguments
        .iter()
        .map(|argument| CString::new(*argument).context("runc argument contains NUL"))
        .collect::<Result<Vec<_>>>()?;
    let pointers = arguments
        .iter()
        .map(|argument| argument.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect::<Vec<_>>();
    // Join the delegated cgroup v2 subtree before execing `runc exec` when
    // active on this VM so root-exec and daemon sessions enter the container's
    // delegated cgroup v2 hierarchy rather than staying in the host root cgroup
    // where `nsdelegate` refuses writes under `/sys/fs/cgroup`.
    join_delegated_cgroup2_procs(Path::new(CGROUP2_WORKSPACE_PATH));
    let result = unsafe { libc::execv(arguments[0].as_ptr(), pointers.as_ptr()) };
    debug_assert_eq!(result, -1);
    Err(io::Error::last_os_error()).context("execute sealed runc session helper")
}

fn runc_helper_environment_is_admitted(environment: &[(OsString, OsString)]) -> bool {
    environment.is_empty()
        || (environment.len() == 1
            && environment[0].0 == OsStr::new("SHELL")
            && environment[0].1 == OsStr::new(INIT_PATH))
}

fn validate_runc_process_path(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "runc process path is not absolute");
    ensure!(
        path.parent() == Some(Path::new(RUNC_PROCESS_PATH)),
        "runc process path is outside private tmpfs"
    );
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| anyhow::anyhow!("runc process filename is invalid"))?;
    let id = name
        .strip_suffix(".json")
        .ok_or_else(|| anyhow::anyhow!("runc process filename is invalid"))?;
    let parsed = uuid::Uuid::parse_str(id).context("runc process filename is invalid")?;
    ensure!(!parsed.is_nil(), "runc process filename is invalid");
    Ok(())
}

/// Container PID 1 initialization mode passed to `/init workspace-init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceInitMode {
    Image,
    Cgroup2,
    Systemd,
}

/// Stable trusted container PID 1 used beneath runc. It runs the generation-
/// bound install step, starts the image process and startup script as the
/// resolved image identity, reports readiness over its inherited private
/// descriptor, and then remains as the durable exec/PTY namespace target.
pub fn run_workspace_init(mode: WorkspaceInitMode) -> Result<()> {
    let systemd = mode == WorkspaceInitMode::Systemd;
    if unsafe { libc::getpid() } != 1 {
        return fail_workspace_init(
            "workspace-identity-failed",
            anyhow::anyhow!("workspace init must be container PID 1"),
        );
    }
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == -1 {
        let error = anyhow::Error::new(io::Error::last_os_error())
            .context("confine workspace init process state");
        return fail_workspace_init("workspace-confinement-failed", error);
    }
    if let Err(error) = confine_workspace_readiness_descriptor() {
        return fail_workspace_init("workspace-confinement-failed", error);
    }
    let deadline = Instant::now() + WORKSPACE_START_TIMEOUT;
    match mode {
        WorkspaceInitMode::Systemd => {
            if let Err(error) = systemd_init::prepare_container_for_systemd(deadline) {
                return fail_workspace_init("workspace-confinement-failed", error);
            }
        }
        WorkspaceInitMode::Cgroup2 => {
            if let Err(error) = systemd_init::prepare_container_cgroup2(deadline) {
                return fail_workspace_init("workspace-confinement-failed", error);
            }
        }
        WorkspaceInitMode::Image => {}
    }
    let (plan, mut workload) = match read_container_workspace_plan().and_then(hosted::with_workload)
    {
        Ok(plans) => plans,
        Err(error) => return fail_workspace_init("workspace-plan-invalid", error),
    };
    if systemd {
        systemd_init::ensure_xdg_runtime_dir(&mut workload.environment, plan.identity.uid);
    }
    if let Err(error) = prepare_container_docker_socket(&plan.identity) {
        return fail_workspace_init("workspace-confinement-failed", error);
    }
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = request_poweroff_signal as *const () as usize;
    action.sa_flags = libc::SA_NOCLDSTOP;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    for signal in [libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
            let error = anyhow::Error::new(io::Error::last_os_error())
                .context("install workspace init signal handler");
            return fail_workspace_init("workspace-signal-failed", error);
        }
    }
    POWEROFF_REQUESTED.store(false, Ordering::Release);

    let bootstrap = match BootstrapChild::receive(deadline) {
        Ok(bootstrap) => bootstrap,
        Err(error) => return fail_workspace_init("workspace-confinement-failed", error),
    };
    ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
    let daemon_scope = if matches!(
        mode,
        WorkspaceInitMode::Systemd | WorkspaceInitMode::Cgroup2
    ) {
        match systemd_init::open_daemon_scope_procs() {
            Ok(file) => Some(file),
            Err(error) => return fail_workspace_init("workspace-confinement-failed", error),
        }
    } else {
        None
    };
    let credential_forwarder = if hosted::uses_local_credential_forwarder() {
        match spawn_credential_forwarder(&plan, daemon_scope.as_ref()) {
            Ok(forwarder) => Some(forwarder),
            Err(error) => {
                return fail_workspace_init("workspace-credential-forwarder-failed", error);
            }
        }
    } else {
        None
    };
    if let Err(error) = run_workspace_install(&plan, deadline, &bootstrap)
        .and_then(|()| acknowledge_workspace_install(&plan, deadline))
    {
        return fail_workspace_init("workspace-install-failed", error);
    }
    if !workload.workload_args.is_empty() {
        ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
        let _workload =
            match bootstrap
                .channel(BootstrapPhase::Image, deadline)
                .and_then(|channel| {
                    spawn_workspace_process(
                        &workload,
                        &workload.workload_args,
                        &workload.workload_cwd,
                        "start image workload",
                        channel,
                        deadline,
                        hosted::workload_listener(),
                        hosted::workload_root_exec_token(),
                        hosted::workload_ssh_listener(),
                        hosted::workload_platform_dial(),
                        daemon_scope.as_ref(),
                        None,
                    )
                }) {
                Ok(workload) => workload,
                Err(error) => return fail_workspace_init("workspace-workload-failed", error),
            };
    }
    // Startup runs in the background once per actual container boot, not per
    // daemon session or supervisor adoption. Spawn success is not application
    // readiness, and this PID 1 does not restart an exited application.
    ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
    let _startup = match start_workspace_script(&plan, |plan, arguments, directory, action| {
        let channel = bootstrap.channel(BootstrapPhase::Startup, deadline)?;
        spawn_workspace_process(
            plan,
            arguments,
            directory,
            action,
            channel,
            deadline,
            None,
            None,
            None,
            None,
            daemon_scope.as_ref(),
            None,
        )
    }) {
        Ok(startup) => startup,
        Err(error) => {
            setup_capture::write_container_setup_log(&crate::setup_log::SetupLogRecord {
                phase: crate::setup_log::SetupPhase::Startup,
                status: crate::setup_log::SetupExitStatus::FailedToStart,
                truncated: false,
                output: b"failed to start workspace startup script\n".to_vec(),
            });
            return fail_workspace_init("workspace-startup-failed", error);
        }
    };
    drop(daemon_scope);
    ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
    publish_workspace_readiness(&plan)?;
    drop(bootstrap);

    if systemd {
        return systemd_init::exec_systemd();
    }
    shutdown::wait_for_poweroff(credential_forwarder, &POWEROFF_REQUESTED)
}

/// Synthetic, static workload used by the checked-in native acceptance gate.
/// It deliberately has no provider, host, or ambient credential integration.
pub fn run_docker_fixture(arguments: Vec<OsString>) -> Result<()> {
    let mut arguments = arguments.into_iter();
    let action = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| anyhow::anyhow!("Docker fixture requires one action"))?;
    match action.as_str() {
        "emit" => {
            let value = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("Docker emit fixture requires one value"))?;
            ensure!(arguments.next().is_none(), "Docker emit accepts one value");
            println!("{value}");
            Ok(())
        }
        // Run through `docker exec`: the scratch image has only `/init`, so
        // any of the guest's own paths means the exec landed at the guest's
        // root instead of the container's (#5418).
        "assert-container-root" => {
            ensure!(
                arguments.next().is_none(),
                "Docker container root check accepts no value"
            );
            for guest_path in [
                STATE_MOUNT_PATH,
                ROOT_MOUNT_PATH,
                WORKSPACE_PATH,
                "/run/codewire",
            ] {
                ensure!(
                    fs::symlink_metadata(guest_path).is_err(),
                    "docker exec sees the guest's {guest_path}"
                );
            }
            println!("docker-exec-root-ok");
            Ok(())
        }
        "write-volume" => {
            let value = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("Docker volume fixture requires one value"))?;
            ensure!(
                arguments.next().is_none(),
                "Docker volume write accepts one value"
            );
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open("/data/value")
                .context("create Docker volume marker")?;
            file.write_all(value.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all())
                .context("persist Docker volume marker")
        }
        "read-volume" => {
            ensure!(
                arguments.next().is_none(),
                "Docker volume read accepts no value"
            );
            let bytes = read_bounded(Path::new("/data/value"), 4096)
                .context("read Docker volume marker")?;
            ensure!(bytes.len() < 4096, "Docker volume marker is too large");
            io::stdout()
                .write_all(&bytes)
                .context("emit Docker volume marker")
        }
        "serve" => {
            let port = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or_else(|| anyhow::anyhow!("Docker server fixture port is invalid"))?;
            ensure!(arguments.next().is_none(), "Docker server accepts one port");
            let listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
                .context("bind Docker fixture server")?;
            loop {
                let (mut stream, _) = listener.accept().context("accept Docker fixture request")?;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\ndocker-port-local",
                    )
                    .context("write Docker fixture response")?;
            }
        }
        "fill-bytes" => {
            ensure!(
                arguments.next().is_none(),
                "Docker byte fill accepts no value"
            );
            let path = Path::new("/data/fill");
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .context("create Docker byte exhaustion fixture")?;
            let chunk = vec![0xa5_u8; 1024 * 1024];
            let mut exhausted = false;
            for _ in 0..2048 {
                match file.write_all(&chunk) {
                    Ok(()) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                        exhausted = true;
                        break;
                    }
                    Err(error) => return Err(error).context("fill Docker data disk by bytes"),
                }
            }
            drop(file);
            ensure!(exhausted, "Docker byte fixture did not reach ENOSPC");
            fs::remove_file(path).context("remove Docker byte exhaustion fixture")?;
            File::open("/data")
                .and_then(|directory| directory.sync_all())
                .context("persist Docker byte exhaustion cleanup")?;
            println!("docker-byte-enospc-ok");
            Ok(())
        }
        "fill-inodes" => {
            ensure!(
                arguments.next().is_none(),
                "Docker inode fill accepts no value"
            );
            let root = Path::new("/data/inodes");
            fs::create_dir(root).context("create Docker inode exhaustion directory")?;
            let mut exhausted = false;
            for index in 0..250_000_u32 {
                let path = root.join(format!("{index:06x}"));
                match OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)
                {
                    Ok(_) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                        exhausted = true;
                        break;
                    }
                    Err(error) => return Err(error).context("fill Docker data disk by inodes"),
                }
            }
            ensure!(exhausted, "Docker inode fixture did not reach ENOSPC");
            for entry in fs::read_dir(root).context("read Docker inode exhaustion directory")? {
                fs::remove_file(entry?.path()).context("remove Docker inode exhaustion file")?;
            }
            fs::remove_dir(root).context("remove Docker inode exhaustion directory")?;
            File::open("/data")
                .and_then(|directory| directory.sync_all())
                .context("persist Docker inode exhaustion cleanup")?;
            println!("docker-inode-enospc-ok");
            Ok(())
        }
        "spam-log" => {
            let length = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|length| *length > 0 && *length <= 64 * 1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("Docker log fixture length is invalid"))?;
            ensure!(
                arguments.next().is_none(),
                "Docker log fixture accepts one length"
            );
            let chunk = [b'x'; 64 * 1024];
            let mut remaining = length;
            let mut stdout = io::stdout().lock();
            while remaining != 0 {
                let write_length = remaining.min(chunk.len());
                stdout
                    .write_all(&chunk[..write_length])
                    .context("write Docker log fixture")?;
                remaining -= write_length;
            }
            stdout.flush().context("flush Docker log fixture")
        }
        "assert-boundary" => {
            ensure!(
                arguments.next().is_none(),
                "Docker boundary fixture accepts no value"
            );
            ensure_docker_host_mount_confined(Path::new("/host"))?;
            println!("docker-privileged-boundary-ok");
            Ok(())
        }
        "crash-dockerd" => {
            ensure!(
                arguments.next().is_none(),
                "Docker crash fixture accepts no value"
            );
            let mut dockerd_pid = None;
            for entry in fs::read_dir("/proc").context("read guest process table")? {
                let entry = entry?;
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|value| value.parse::<libc::pid_t>().ok())
                    .filter(|pid| *pid > 1)
                else {
                    continue;
                };
                let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
                if comm.trim() == "dockerd" {
                    ensure!(
                        dockerd_pid.replace(pid).is_none(),
                        "multiple dockerd processes found"
                    );
                }
            }
            let pid = dockerd_pid.ok_or_else(|| anyhow::anyhow!("dockerd process is absent"))?;
            ensure!(
                unsafe { libc::kill(pid, libc::SIGKILL) } == 0,
                "kill guest-local dockerd: {}",
                io::Error::last_os_error()
            );
            Ok(())
        }
        _ => bail!("unknown Docker fixture action"),
    }
}

fn prepare_container_docker_socket(identity: &WorkspaceIdentity) -> Result<()> {
    let source = Path::new(CONTAINER_DOCKER_SOCKET_PATH);
    let enabled = fs::symlink_metadata(CONTAINER_DOCKER_ENABLED_PATH)
        .is_ok_and(|meta| meta.is_file() && meta.uid() == 0);
    if enabled {
        if let Ok(metadata) = fs::symlink_metadata(source) {
            ensure!(
                metadata.file_type().is_socket() && metadata.uid() == 0,
                "guest-local Docker socket metadata is invalid"
            );
        }
        std::os::unix::fs::symlink(
            CONTAINER_DOCKER_SOCKET_PATH,
            CONTAINER_DEFAULT_DOCKER_SOCKET_PATH,
        )
        .context("publish standard guest-local Docker socket")?;
        ensure!(
            fs::read_link(CONTAINER_DEFAULT_DOCKER_SOCKET_PATH)
                .ok()
                .as_deref()
                == Some(source),
            "standard guest-local Docker socket target changed"
        );
        return Ok(());
    }
    match fs::symlink_metadata(source) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket()
                    && metadata.uid() == 0
                    && metadata.gid() == identity.gid
                    && metadata.permissions().mode() & 0o777 == 0o660,
                "guest-local Docker socket metadata is invalid"
            );
            std::os::unix::fs::symlink(
                CONTAINER_DOCKER_SOCKET_PATH,
                CONTAINER_DEFAULT_DOCKER_SOCKET_PATH,
            )
            .context("publish standard guest-local Docker socket")?;
            ensure!(
                fs::read_link(CONTAINER_DEFAULT_DOCKER_SOCKET_PATH)
                    .ok()
                    .as_deref()
                    == Some(source),
                "standard guest-local Docker socket target changed"
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            ensure!(
                fs::symlink_metadata(CONTAINER_DEFAULT_DOCKER_SOCKET_PATH)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
                "Docker-disabled workspace contains an unexpected default socket"
            );
        }
        Err(error) => return Err(error).context("inspect guest-local Docker socket"),
    }
    Ok(())
}

fn read_container_workspace_plan() -> Result<WorkspacePlan> {
    let metadata = fs::symlink_metadata(CONTAINER_PLAN_PATH)
        .context("inspect container workspace execution plan")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= MAX_PLAN_BYTES as u64,
        "container workspace execution plan metadata is invalid"
    );
    let bytes = read_bounded(Path::new(CONTAINER_PLAN_PATH), MAX_PLAN_BYTES + 1)
        .context("read container workspace execution plan")?;
    let plan =
        WorkspacePlan::decode(&bytes).context("validate container workspace execution plan")?;
    plan.require_active()
        .context("container workspace execution plan must bind installation intent")?;
    Ok(plan)
}

fn run_workspace_install(
    plan: &WorkspacePlan,
    deadline: Instant,
    bootstrap: &BootstrapChild,
) -> Result<()> {
    ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
    if !workspace_install_required(Path::new(CONTAINER_INSTALL_STATE_PATH), plan)?
        || plan.install_command.is_empty()
    {
        return Ok(());
    }

    let arguments = vec![
        plan.identity.shell.clone(),
        "-lc".to_owned(),
        plan.install_command.clone(),
    ];
    let channel = bootstrap.channel(BootstrapPhase::Install, deadline)?;
    let (mut output_reader, output_writer) = setup_capture::create_output_pipe()?;
    let child = spawn_workspace_process(
        plan,
        &arguments,
        &plan.session_cwd,
        "start workspace install command",
        channel,
        deadline,
        None,
        None,
        None,
        None,
        None,
        Some(&output_writer),
    )?;
    drop(output_writer);
    wait_workspace_install(
        child,
        Some(&mut output_reader),
        deadline,
        &POWEROFF_REQUESTED,
    )
}

fn ensure_workspace_start_active(deadline: Instant, canceled: &AtomicBool) -> Result<()> {
    ensure!(
        !canceled.load(Ordering::Acquire),
        "workspace startup was canceled"
    );
    ensure!(Instant::now() < deadline, "workspace startup timed out");
    Ok(())
}

fn wait_workspace_install(
    mut child: std::process::Child,
    mut output_reader: Option<&mut File>,
    deadline: Instant,
    canceled: &AtomicBool,
) -> Result<()> {
    let mut tail = crate::setup_log::BoundedTail::new(crate::setup_log::MAX_SETUP_LOG_BYTES);
    let mut exit_status = None;
    let result = (|| {
        loop {
            if let Some(reader) = output_reader.as_deref_mut() {
                setup_capture::drain_nonblocking(reader, &mut tail);
            }
            ensure_workspace_start_active(deadline, canceled)?;
            if let Some(status) = child
                .try_wait()
                .context("observe workspace install command")?
            {
                if let Some(reader) = output_reader.as_deref_mut() {
                    setup_capture::drain_remaining_nonblocking(reader, &mut tail);
                }
                exit_status = Some(setup_capture::exit_status_from_std(status));
                ensure_workspace_start_active(deadline, canceled)?;
                ensure!(status.success(), "workspace install command failed");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() {
        stop_workspace_install(&mut child)?;
        if let Some(reader) = output_reader {
            setup_capture::drain_remaining_nonblocking(reader, &mut tail);
        }
    }
    let (output, truncated) = tail.into_parts();
    setup_capture::write_container_setup_log(&crate::setup_log::SetupLogRecord {
        phase: crate::setup_log::SetupPhase::Install,
        status: exit_status.unwrap_or(crate::setup_log::SetupExitStatus::FailedToStart),
        truncated,
        output,
    });
    result
}

fn stop_workspace_install(child: &mut std::process::Child) -> Result<()> {
    let pid = libc::pid_t::try_from(child.id()).context("workspace install PID is invalid")?;
    ensure!(pid > 1, "workspace install PID is invalid");
    let killed = unsafe { libc::kill(-pid, libc::SIGKILL) };
    if killed == -1 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
        return Err(io::Error::last_os_error()).context("stop workspace install process group");
    }
    let deadline = Instant::now() + WORKSPACE_STOP_TIMEOUT;
    loop {
        if child
            .try_wait()
            .context("reap workspace install command")?
            .is_some()
        {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "workspace install cleanup timed out"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn start_workspace_script<T>(
    plan: &WorkspacePlan,
    spawn: impl FnOnce(&WorkspacePlan, &[String], &str, &'static str) -> Result<T>,
) -> Result<Option<T>> {
    if plan.startup_script.is_empty() {
        return Ok(None);
    }
    let arguments = vec![
        plan.identity.shell.clone(),
        "-lc".to_owned(),
        plan.startup_script.clone(),
    ];
    spawn(
        plan,
        &arguments,
        &plan.session_cwd,
        "start workspace startup script",
    )
    .map(Some)
}

/// Bootstrap owner supplies an already-authorized private channel, not values.
/// The final workspace-exec (after identity/capability drop) owns the recipient.
/// When `listener` is given, passes it as descriptor 9 with output to the log
/// pipe (only for the hosted workload).
#[allow(clippy::too_many_arguments)]
fn spawn_workspace_process(
    plan: &WorkspacePlan,
    arguments: &[String],
    working_directory: &str,
    action: &'static str,
    projection_channel: Option<UnixStream>,
    deadline: Instant,
    listener: Option<std::os::fd::RawFd>,
    root_exec_token: Option<std::os::fd::RawFd>,
    ssh_listener: Option<std::os::fd::RawFd>,
    platform_dial: Option<std::os::fd::RawFd>,
    cgroup_procs: Option<&File>,
    captured_output: Option<&File>,
) -> Result<std::process::Child> {
    let (program, remaining) = arguments
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("workspace process command is empty"))?;
    ensure!(
        Path::new(working_directory).is_absolute(),
        "workspace process directory is not absolute"
    );
    let working_directory = CString::new(working_directory.as_bytes())
        .context("workspace process directory contains NUL")?;
    let status = projection_channel
        .as_ref()
        .map(|_| UnixStream::pair())
        .transpose()?;
    // Keep source descriptors above both fixed destinations, independent of
    // allocation order and of std::process's own exec-error descriptor.
    let projection_descriptor = projection_channel
        .as_ref()
        .map(|channel| rustix::io::fcntl_dupfd_cloexec(channel, 5))
        .transpose()?;
    let status_descriptor = status
        .as_ref()
        .map(|(_, writer)| rustix::io::fcntl_dupfd_cloexec(writer, 5))
        .transpose()?;
    let mut command = if projection_channel.is_some() {
        let mut command = Command::new(CONTAINER_INIT_PATH);
        command.args([
            "workspace-exec",
            "--projection-fd=3",
            "--projection-status-fd=4",
        ]);
        command.arg(program);
        command
    } else {
        Command::new(program)
    };
    let (stdout_stdio, stderr_stdio) = if let Some(writer) = captured_output {
        (
            Stdio::from(writer.try_clone().context("clone setup stdout pipe")?),
            Stdio::from(writer.try_clone().context("clone setup stderr pipe")?),
        )
    } else {
        (
            hosted_ingress::workload_output(listener),
            hosted_ingress::workload_output(listener),
        )
    };
    command
        .args(remaining)
        .env_clear()
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);
    for entry in &runtime_path_environment(&plan.environment, Path::new(CW_RUNTIME_ROOT).is_dir()) {
        let (key, value) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("sealed workspace environment is invalid"))?;
        command.env(key, value);
    }
    let uid = plan.identity.uid;
    let gid = plan.identity.gid;
    let additional_gids = plan
        .identity
        .additional_gids
        .iter()
        .map(|gid| *gid as libc::gid_t)
        .collect::<Vec<_>>();
    let projection_fd = projection_descriptor.as_ref().map(AsRawFd::as_raw_fd);
    let status_fd = status_descriptor.as_ref().map(AsRawFd::as_raw_fd);
    let listener_fd = listener;
    let cgroup_procs_fd = cgroup_procs.map(AsRawFd::as_raw_fd);
    unsafe {
        command.pre_exec(move || {
            if let Some(fd) = cgroup_procs_fd
                && libc::write(fd, b"0\n".as_ptr().cast(), 2) != 2
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(descriptor) = projection_fd
                && ((descriptor != 3 && libc::dup2(descriptor, 3) == -1)
                    || libc::fcntl(3, libc::F_SETFD, 0) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(descriptor) = status_fd
                && (libc::dup2(descriptor, 4) == -1 || libc::fcntl(4, libc::F_SETFD, 0) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            // After 3 and 4 are placed, so 9, 10 and 11 may reuse a source descriptor.
            if let Some(descriptor) = listener_fd
                && (libc::dup2(descriptor, 9) == -1 || libc::fcntl(9, libc::F_SETFD, 0) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(descriptor) = root_exec_token
                && (libc::dup2(descriptor, codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD) == -1
                    || libc::fcntl(
                        codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD,
                        libc::F_SETFD,
                        0,
                    ) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(descriptor) = ssh_listener
                && (libc::dup2(descriptor, crate::hosted_control::HOSTED_SSH_LISTENER_FD) == -1
                    || libc::fcntl(
                        crate::hosted_control::HOSTED_SSH_LISTENER_FD,
                        libc::F_SETFD,
                        0,
                    ) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(descriptor) = platform_dial
                && (libc::dup2(descriptor, crate::hosted_control::HOSTED_PLATFORM_DIAL_FD) == -1
                    || libc::fcntl(
                        crate::hosted_control::HOSTED_PLATFORM_DIAL_FD,
                        libc::F_SETFD,
                        0,
                    ) == -1)
            {
                return Err(io::Error::last_os_error());
            }
            let keep_dac_override = root_exec_token.is_some();
            if keep_dac_override && libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgroups(additional_gids.len(), additional_gids.as_ptr()) == -1
                || libc::setgid(gid as libc::gid_t) == -1
                || libc::setuid(uid as libc::uid_t) == -1
                // The workspace and home are deliberately mode 0700 and
                // owned by the image identity. Enter the sealed working
                // directory only after dropping identity; PID 1 does not
                // retain CAP_DAC_OVERRIDE merely to traverse it as root.
                || libc::chdir(working_directory.as_ptr()) == -1
            {
                return Err(io::Error::last_os_error());
            }
            // No-new-privileges is the container's (oci_config.rs): set for
            // a VM without Docker and inherited here, off with Docker on so
            // that `sudo` works in an install or startup command (#5464).
            // For the hosted daemon on non-confidential `standard` VMs where
            // default `ExecSession` runs as root (`root_exec_token.is_some()`),
            // retain only `CAP_DAC_OVERRIDE` across `execve` so `FileService`
            // can read/write inside root-owned workspace directories created by
            // `ExecSession`; the daemon clears ambient/inheritable caps on
            // startup so child processes never inherit it.
            if keep_dac_override {
                retain_dac_override_for_hosted_daemon()?;
            } else {
                clear_process_capabilities()?;
            }
            Ok(())
        });
    }
    let mut child = command.spawn().with_context(|| action)?;
    drop(projection_channel);
    drop(projection_descriptor);
    drop(status_descriptor);
    if let Some((status, writer)) = status {
        drop(writer);
        bootstrap::wait_exec_status(&mut child, status, deadline)?;
    }
    Ok(child)
}

fn spawn_credential_forwarder(
    plan: &WorkspacePlan,
    cgroup_procs: Option<&File>,
) -> Result<std::process::Child> {
    let (mut readiness, readiness_writer) =
        UnixStream::pair().context("create credential forwarder readiness channel")?;
    readiness
        .set_read_timeout(Some(CREDENTIAL_FORWARDER_START_TIMEOUT))
        .context("bound credential forwarder readiness wait")?;
    let readiness_fd = readiness_writer.as_raw_fd();
    let cgroup_procs_fd = cgroup_procs.map(AsRawFd::as_raw_fd);
    let uid = plan.identity.uid;
    let gid = plan.identity.gid;
    let additional_gids = plan
        .identity
        .additional_gids
        .iter()
        .map(|gid| *gid as libc::gid_t)
        .collect::<Vec<_>>();
    let mut command = Command::new(CONTAINER_INIT_PATH);
    command
        .arg("credential-forwarder")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if let Some(fd) = cgroup_procs_fd
                && libc::write(fd, b"0\n".as_ptr().cast(), 2) != 2
            {
                return Err(io::Error::last_os_error());
            }
            if readiness_fd != CREDENTIAL_FORWARDER_READY_FD
                && libc::dup2(readiness_fd, CREDENTIAL_FORWARDER_READY_FD) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(CREDENTIAL_FORWARDER_READY_FD, libc::F_SETFD, 0) == -1
                || libc::setgroups(additional_gids.len(), additional_gids.as_ptr()) == -1
                || libc::setgid(gid as libc::gid_t) == -1
                || libc::setuid(uid as libc::uid_t) == -1
            {
                return Err(io::Error::last_os_error());
            }
            clear_process_capabilities()?;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .context("start credential loopback forwarder")?;
    drop(readiness_writer);
    let mut actual = vec![0_u8; CREDENTIAL_FORWARDER_READY.len()];
    if readiness.read_exact(&mut actual).is_err()
        || actual != CREDENTIAL_FORWARDER_READY
        || child
            .try_wait()
            .context("observe credential loopback forwarder readiness")?
            .is_some()
    {
        let _ = child.kill();
        let _ = child.wait();
        bail!("credential loopback forwarder did not become ready");
    }
    Ok(child)
}

pub async fn run_credential_forwarder() -> Result<()> {
    ensure!(
        unsafe { libc::getpid() } != 1,
        "credential forwarder must not be container PID 1"
    );
    ensure!(
        std::env::vars_os().next().is_none(),
        "credential forwarder refuses an ambient environment"
    );
    let _identity = read_guest_identity()?;
    ensure_init_is_expected(true)?;
    clear_process_capabilities().context("clear credential forwarder capabilities")?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == -1
        || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == -1
    {
        return Err(io::Error::last_os_error()).context("confine credential forwarder process");
    }

    let listener = TcpListener::bind((
        std::net::Ipv4Addr::LOCALHOST,
        codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT,
    ))
    .await
    .context("bind credential forwarder IPv4 loopback")?;
    let address = listener
        .local_addr()
        .context("inspect credential forwarder listener")?;
    ensure!(
        address.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            && address.port() == codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT,
        "credential forwarder listener identity is invalid"
    );
    publish_credential_forwarder_readiness()?;

    let permits = Arc::new(Semaphore::new(CREDENTIAL_FORWARDER_CONNECTION_LIMIT));
    loop {
        let (mut client, _) = listener
            .accept()
            .await
            .context("accept credential loopback connection")?;
        let _ = client.set_nodelay(true);
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            write_refusal(&mut client, codewire_access::Refusal::Busy).await;
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let upstream = tokio::time::timeout(
                Duration::from_secs(1),
                TokioUnixStream::connect(CONTAINER_CREDENTIAL_SOCKET),
            )
            .await;
            let Ok(Ok(mut upstream)) = upstream else {
                write_refusal(&mut client, codewire_access::Refusal::CredentialUnavailable).await;
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
    }
}

fn publish_credential_forwarder_readiness() -> Result<()> {
    ensure!(
        unsafe { libc::fcntl(CREDENTIAL_FORWARDER_READY_FD, libc::F_GETFD) } != -1,
        "credential forwarder readiness descriptor is absent"
    );
    let mut stream = unsafe { UnixStream::from_raw_fd(CREDENTIAL_FORWARDER_READY_FD) };
    let stat = rustix::fs::fstat(&stream).context("inspect credential readiness descriptor")?;
    ensure!(
        RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Socket,
        "credential readiness descriptor is not a socket"
    );
    stream
        .write_all(CREDENTIAL_FORWARDER_READY)
        .context("publish credential forwarder readiness")?;
    stream
        .flush()
        .context("flush credential forwarder readiness")
}

/// Answer a managed-route connection this forwarder can't relay, before
/// reading its request, so no provider is named.
async fn write_refusal(stream: &mut tokio::net::TcpStream, refusal: codewire_access::Refusal) {
    // A failed write is the client's own disconnect; there is no one to tell.
    let _ = stream.write_all(&refusal_bytes(refusal)).await;
    let _ = stream.shutdown().await;
}

/// The bridge's refusal rendering on a raw HTTP/1.1 connection. The reason
/// phrase is not read by clients; the status code and headers are.
fn refusal_bytes(refusal: codewire_access::Refusal) -> Vec<u8> {
    let body = refusal.body(None, None);
    let mut head = format!("HTTP/1.1 {} Refused\r\n", refusal.status());
    for (name, value) in refusal.headers() {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    ));
    head.into_bytes()
}

const CAP_DAC_OVERRIDE_BIT: libc::c_ulong = 1;
const CAP_DAC_OVERRIDE_MASK: u32 = 1 << 1;

fn hosted_daemon_dac_override_cap_data() -> [LinuxCapabilityData; 2] {
    [
        LinuxCapabilityData {
            effective: CAP_DAC_OVERRIDE_MASK,
            permitted: CAP_DAC_OVERRIDE_MASK,
            inheritable: CAP_DAC_OVERRIDE_MASK,
        },
        LinuxCapabilityData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ]
}

fn retain_dac_override_for_hosted_daemon() -> io::Result<()> {
    let mut header = LinuxCapabilityHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = hosted_daemon_dac_override_cap_data();
    // SAFETY: `header` and `data` match the Linux v3 `capset` ABI layout.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `PR_CAP_AMBIENT_RAISE` takes the capability index as arg3.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_RAISE,
            CAP_DAC_OVERRIDE_BIT,
            0,
            0,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `PR_SET_KEEPCAPS` takes 0 or 1 as arg2.
    if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn clear_process_capabilities() -> io::Result<()> {
    let mut header = LinuxCapabilityHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [LinuxCapabilityData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn install_completion(plan: &WorkspacePlan) -> Result<Vec<u8>> {
    let identity = plan
        .installation_identity()
        .context("validate workspace install identity")?;
    Ok(format!("codewire-workspace-install-v1 {}\n", identity).into_bytes())
}

fn valid_install_state(bytes: &[u8]) -> bool {
    if bytes == PENDING_INSTALL_STATE {
        return true;
    }
    let Some(digest) = bytes
        .strip_prefix(b"codewire-workspace-install-v1 ")
        .and_then(|value| value.strip_suffix(b"\n"))
    else {
        return false;
    };
    digest.len() == 64
        && digest
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn workspace_ready_message(plan: &WorkspacePlan) -> Result<Vec<u8>> {
    let bytes = plan
        .encode()
        .context("encode workspace readiness identity")?;
    Ok(format!("CWREADY1 {}\n", Sha256Value::calculate(&bytes)).into_bytes())
}

fn workspace_install_acknowledgement(plan: &WorkspacePlan) -> Result<Vec<u8>> {
    Ok(format!("CWINSTALLED1 {}\n", Sha256Value::calculate(&plan.encode()?)).into_bytes())
}

fn acknowledge_workspace_install(plan: &WorkspacePlan, deadline: Instant) -> Result<()> {
    // Keep the original private descriptor for final Ready/failure. The clone
    // is close-on-exec too; no image command may participate in this handshake.
    let descriptor = unsafe { BorrowedFd::borrow_raw(WORKSPACE_READY_FD) }
        .try_clone_to_owned()
        .context("borrow trusted workspace readiness channel")?;
    let mut stream = UnixStream::from(descriptor);
    let stat = rustix::fs::fstat(&stream).context("inspect workspace readiness descriptor")?;
    ensure!(
        RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Socket,
        "workspace readiness descriptor is not a socket"
    );
    exchange_workspace_install_acknowledgement(&mut stream, plan, deadline, &POWEROFF_REQUESTED)
}

fn exchange_workspace_install_acknowledgement(
    stream: &mut UnixStream,
    plan: &WorkspacePlan,
    deadline: Instant,
    canceled: &AtomicBool,
) -> Result<()> {
    ensure_workspace_start_active(deadline, canceled)?;
    stream
        .set_nonblocking(true)
        .context("bound workspace install acknowledgement channel")?;
    stream
        .write_all(&install_completion(plan)?)
        .context("publish trusted workspace install completion")?;
    let expected = workspace_install_acknowledgement(plan)?;
    let mut received = Vec::with_capacity(expected.len());
    loop {
        ensure_workspace_start_active(deadline, canceled)?;
        match advance_workspace_readiness(stream, &expected, &mut received)? {
            WorkspaceReadiness::Pending => thread::sleep(Duration::from_millis(20)),
            WorkspaceReadiness::Ready => {
                return ensure_workspace_start_active(deadline, canceled);
            }
            WorkspaceReadiness::Failed(_) => {
                bail!("trusted workspace install was not acknowledged")
            }
        }
    }
}

fn confine_workspace_readiness_descriptor() -> Result<()> {
    let flags = unsafe { libc::fcntl(WORKSPACE_READY_FD, libc::F_GETFD) };
    if flags == -1
        || unsafe { libc::fcntl(WORKSPACE_READY_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
    {
        return Err(io::Error::last_os_error()).context("confine workspace readiness descriptor");
    }
    Ok(())
}

fn publish_workspace_readiness(plan: &WorkspacePlan) -> Result<()> {
    let flags = unsafe { libc::fcntl(WORKSPACE_READY_FD, libc::F_GETFD) };
    ensure!(flags != -1, "workspace readiness descriptor is absent");
    let mut stream = unsafe { UnixStream::from_raw_fd(WORKSPACE_READY_FD) };
    let stat = rustix::fs::fstat(&stream).context("inspect workspace readiness descriptor")?;
    ensure!(
        RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Socket,
        "workspace readiness descriptor is not a socket"
    );
    let message = workspace_ready_message(plan)?;
    ensure!(
        message.len() <= WORKSPACE_READY_LIMIT,
        "workspace readiness message is invalid"
    );
    stream
        .write_all(&message)
        .context("publish trusted workspace readiness")?;
    stream.flush().context("flush trusted workspace readiness")
}

/// Preserve the daemon's exact-child lifecycle across the runc client hop.
/// The runc client is this process's parent; if transport cleanup kills that
/// client, the kernel kills the in-container command even when the command
/// ignores ordinary termination signals.
pub fn run_workspace_exec(command: Vec<OsString>) -> Result<()> {
    ensure!(
        unsafe { libc::getpid() } != 1,
        "workspace exec trampoline must not be container PID 1"
    );
    let projected = command
        .first()
        .is_some_and(|argument| argument == "--projection-fd=3");
    let command = if projected {
        &command[1..]
    } else {
        &command[..]
    };
    let has_status = projected
        && command
            .first()
            .is_some_and(|argument| argument == "--projection-status-fd=4");
    let command = if has_status { &command[1..] } else { command };
    ensure!(
        !command.is_empty() && !command[0].is_empty(),
        "workspace exec command is empty"
    );
    let parent = unsafe { libc::getppid() };
    ensure!(
        projected || parent != 1,
        "workspace exec lost its runc parent"
    );
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == -1 {
        return Err(io::Error::last_os_error()).context("bind workspace exec to its runc parent");
    }
    ensure!(
        unsafe { libc::getppid() } == parent,
        "workspace exec runc parent changed during admission"
    );

    if projected {
        ensure!(
            unsafe { libc::fcntl(3, libc::F_GETFD) } >= 0,
            "environment launcher channel is absent"
        );
        // Consume the sole inherited private channel; shared framing closes it
        // before the target command inherits its intended application values.
        let channel = unsafe { UnixStream::from_raw_fd(3) };
        if has_status {
            ensure!(
                unsafe { libc::fcntl(4, libc::F_GETFD) } >= 0,
                "environment launcher status channel is absent"
            );
            let status = unsafe { UnixStream::from_raw_fd(4) };
            return codewire_workload_secrets::launcher::exec_from_channel_with_status(
                channel, command, status,
            )
            .context("execute projected bootstrap process");
        }
        return codewire_workload_secrets::launcher::exec_from_channel(channel, command)
            .context("execute projected workspace process");
    }

    let arguments = command
        .iter()
        .map(|argument| {
            CString::new(argument.as_bytes()).context("workspace exec argument contains NUL")
        })
        .collect::<Result<Vec<_>>>()?;
    let pointers = arguments
        .iter()
        .map(|argument| argument.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect::<Vec<_>>();
    join_container_init_cgroup_ns();
    let result = unsafe { libc::execvp(arguments[0].as_ptr(), pointers.as_ptr()) };
    debug_assert_eq!(result, -1);
    Err(crate::exec_failure::ExecFailed::last_os_error(&command[0]).into())
}

/// Move the current process into the container's delegated cgroup v2 subtree
/// (`<workspace_cgroup>/init.scope/cgroup.procs`, falling back to
/// `<workspace_cgroup>/cgroup.procs`) when present. No-op when delegated
/// cgroup v2 is not active (confidential SEV-SNP or non-root containers).
pub(crate) fn join_delegated_cgroup2_procs(workspace_cgroup: &Path) -> bool {
    for candidate in [
        workspace_cgroup.join("init.scope").join("cgroup.procs"),
        workspace_cgroup.join("cgroup.procs"),
    ] {
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_file()
            && fs::write(&candidate, b"0\n").is_ok()
        {
            return true;
        }
    }
    false
}

/// When delegated cgroup v2 is mounted at `/sys/fs/cgroup` and this `runc exec`
/// process is still in the host cgroup namespace (because `oci_config` keeps
/// `runc` on cgroup v1 while container PID 1 unshares `CLONE_NEWCGROUP`), join
/// container PID 1's cgroup namespace so `/proc/self/cgroup` and
/// `/sys/fs/cgroup` align under `nsdelegate`.
fn join_container_init_cgroup_ns() {
    if fs::symlink_metadata("/sys/fs/cgroup/cgroup.controllers").is_err() {
        return;
    }
    let (Ok(init_ns), Ok(self_ns)) = (
        fs::read_link("/proc/1/ns/cgroup"),
        fs::read_link("/proc/self/ns/cgroup"),
    ) else {
        return;
    };
    if init_ns == self_ns {
        return;
    }
    let Ok(ns_file) = File::open("/proc/1/ns/cgroup") else {
        return;
    };
    // SAFETY: `ns_file` is a valid open cgroup namespace descriptor for
    // container PID 1; best-effort so non-root sessions without CAP_SYS_ADMIN
    // continue unaffected.
    let _ = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWCGROUP) };
}

fn read_seed_from_discovered_disk() -> Result<Seed> {
    let seed_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        SEED_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    validate_block_device(&seed_device)?;
    read_seed_file(&seed_device)
}

fn read_seed_file(path: &Path) -> Result<Seed> {
    // This limits one avoidable plaintext copy. The daemon's live Config must
    // retain its token to authenticate RPCs, so guest memory is not claimed as
    // a token-secrecy boundary.
    let bytes = Zeroizing::new(
        read_bounded(path, READ_LIMIT)
            .with_context(|| format!("read guest seed disk {}", path.display()))?,
    );
    ensure!(
        bytes.len() == SEED_LEN,
        "guest seed disk has invalid length"
    );
    Seed::decode(&bytes).context("decode guest seed")
}

fn open_setup_device(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let setup = options
        .open(path)
        .with_context(|| format!("open guest setup disk {}", path.display()))?;
    let metadata = setup
        .metadata()
        .with_context(|| format!("inspect guest setup disk {}", path.display()))?;
    ensure!(
        metadata.file_type().is_block_device(),
        "guest setup path is not a block device"
    );
    Ok(setup)
}

fn verify_setup_header(
    input: &mut (impl Read + Seek),
    binding: SetupBinding,
) -> Result<SetupHeader> {
    let total_bytes = input
        .seek(SeekFrom::End(0))
        .context("measure guest setup device")?;
    ensure!(
        total_bytes == binding.total_bytes(),
        "guest setup device size differs from its seed binding"
    );
    input
        .seek(SeekFrom::Start(0))
        .context("rewind guest setup device")?;
    let mut bytes = vec![0_u8; SETUP_HEADER_LEN];
    input
        .read_exact(&mut bytes)
        .context("read guest setup header")?;
    ensure!(
        Sha256Value::calculate(&bytes) == binding.header_sha256(),
        "guest setup header differs from its seed binding"
    );
    let header = SetupHeader::decode(&bytes).context("decode guest setup header")?;
    ensure!(
        header.total_bytes == binding.total_bytes()
            && header.root_generation == binding.root_generation(),
        "guest setup header identity differs from its seed binding"
    );
    let native = match std::env::consts::ARCH {
        "x86_64" => SetupArchitecture::Amd64,
        "aarch64" => SetupArchitecture::Arm64,
        _ => bail!("guest setup architecture is unsupported"),
    };
    ensure!(
        header.architecture == native,
        "guest setup architecture is not native"
    );
    Ok(header)
}

fn persist_workspace_plan(plan: &WorkspacePlan) -> Result<()> {
    persist_workspace_plan_at(Path::new(WORKSPACE_PLAN_PATH), plan)
}

fn persist_workspace_plan_at(path: &Path, plan: &WorkspacePlan) -> Result<()> {
    plan.require_ordinary()
        .context("persist only the ordinary workspace plan")?;
    let bytes = plan.encode().context("encode sealed workspace plan")?;
    ensure_exact_bytes(path, &bytes, 0o400).context("publish sealed workspace plan")
}

fn persist_active_workspace_plan(plan: &WorkspacePlan) -> Result<()> {
    persist_active_workspace_plan_at(Path::new(ACTIVE_WORKSPACE_PLAN_PATH), plan)
}

fn persist_active_workspace_plan_at(path: &Path, plan: &WorkspacePlan) -> Result<()> {
    plan.require_active()
        .context("active workspace plan must bind installation intent")?;
    let bytes = Zeroizing::new(plan.encode().context("encode active workspace plan")?);
    ensure_exact_bytes(path, &bytes, 0o400).context("publish active workspace plan")
}

fn load_active_workspace_plan() -> Result<WorkspacePlan> {
    let metadata = fs::symlink_metadata(ACTIVE_WORKSPACE_PLAN_PATH)
        .context("inspect active workspace plan")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.gid() == unsafe { libc::getegid() }
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= MAX_PLAN_BYTES as u64,
        "active workspace plan metadata is invalid"
    );
    let bytes = Zeroizing::new(
        read_bounded(Path::new(ACTIVE_WORKSPACE_PLAN_PATH), MAX_PLAN_BYTES + 1)
            .context("read active workspace plan")?,
    );
    let plan = WorkspacePlan::decode(&bytes).context("validate active workspace plan")?;
    plan.require_active()
        .context("active workspace plan must bind installation intent")?;
    Ok(plan)
}

fn load_workspace_plan() -> Result<Option<WorkspacePlan>> {
    let metadata = match fs::symlink_metadata(WORKSPACE_PLAN_PATH) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect sealed workspace plan"),
    };
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.gid() == unsafe { libc::getegid() }
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= MAX_PLAN_BYTES as u64,
        "sealed workspace plan metadata is invalid"
    );
    let bytes = read_bounded(Path::new(WORKSPACE_PLAN_PATH), MAX_PLAN_BYTES + 1)
        .context("read sealed workspace plan")?;
    let plan = WorkspacePlan::decode(&bytes).context("validate sealed workspace plan")?;
    require_persisted_workspace_plan(Some(plan)).map(Some)
}

/// Mount the seed-bound direct shares, then bind each kept (`vm_only`) path
/// over its read-write share. The returned keeper rebinds a kept path whose
/// bind a host-side change detached.
fn mount_direct_shares(
    seed: &Seed,
    identity: &WorkspaceIdentity,
) -> Result<Option<vm_only::Keeper>> {
    let Some(plan) = load_direct_share_plan(seed)? else {
        return Ok(None);
    };
    mount_direct_share_plan(&plan, identity)
}

/// The seed-bound direct-share plan, verified against the seed's digest, or
/// none when the seed binds none. Boot mounts it; the daemon reads it to
/// know which mounts below /workspace are the environment's own (#4102).
fn load_direct_share_plan(seed: &Seed) -> Result<Option<DirectSharePlan>> {
    let expected = seed.direct_shares_sha256();
    let metadata = match fs::symlink_metadata(DIRECT_SHARE_PLAN_PATH) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect direct-share guest plan"),
    };
    let (expected, metadata) = match (expected, metadata) {
        (None, None) => return Ok(None),
        (Some(expected), Some(metadata)) => (expected, metadata),
        _ => bail!("direct-share guest plan does not match its seed binding"),
    };
    ensure!(
        metadata.file_type().is_file()
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= MAX_DIRECT_SHARE_PLAN_BYTES as u64,
        "direct-share guest plan metadata is invalid"
    );
    let bytes = read_bounded(
        Path::new(DIRECT_SHARE_PLAN_PATH),
        MAX_DIRECT_SHARE_PLAN_BYTES + 1,
    )
    .context("read direct-share guest plan")?;
    ensure!(
        Sha256Value::calculate(&bytes) == expected,
        "direct-share guest plan differs from its seed binding"
    );
    DirectSharePlan::decode_canonical(&bytes)
        .context("validate direct-share guest plan")
        .map(Some)
}

fn mount_direct_share_plan(
    plan: &DirectSharePlan,
    identity: &WorkspaceIdentity,
) -> Result<Option<vm_only::Keeper>> {
    let workspace = rustix::fs::open(
        PERSISTENT_WORKSPACE_PATH,
        RustixOFlags::PATH
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
    )
    .context("open persistent workspace for direct-share admission")?;
    let mut kept = Vec::new();
    for share in plan.mounts() {
        let relative = Path::new(share.destination())
            .strip_prefix(WORKSPACE_PATH)
            .context("derive direct-share workspace destination")?;
        // A share at /workspace itself mounts on the persistent workspace
        // folder, the plan's only share (#4025).
        let workspace_root = share.destination() == crate::WORKSPACE_ROOT;
        let target_path = if workspace_root {
            PathBuf::from(PERSISTENT_WORKSPACE_PATH)
        } else {
            Path::new(PERSISTENT_WORKSPACE_PATH).join(relative)
        };
        let target_path = target_path
            .to_str()
            .context("direct-share guest destination is not UTF-8")?;
        let target = if workspace_root {
            rustix::fs::open(
                PERSISTENT_WORKSPACE_PATH,
                RustixOFlags::PATH
                    | RustixOFlags::DIRECTORY
                    | RustixOFlags::CLOEXEC
                    | RustixOFlags::NOFOLLOW,
                RustixMode::empty(),
            )
            .context("admit the persistent workspace as the direct-share destination")?
        } else {
            rustix::fs::openat2(
                &workspace,
                relative,
                RustixOFlags::PATH
                    | RustixOFlags::DIRECTORY
                    | RustixOFlags::CLOEXEC
                    | RustixOFlags::NOFOLLOW,
                RustixMode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
            )
            .context("admit direct-share guest destination")?
        };
        let stat = rustix::fs::fstat(&target).context("inspect direct-share guest destination")?;
        ensure!(
            RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Directory,
            "direct-share guest destination is not a directory"
        );
        drop(target);
        let flags = libc::MS_NOSUID
            | libc::MS_NODEV
            | if share.read_only() {
                libc::MS_RDONLY
            } else {
                0
            };
        mount_fs(share.tag(), target_path, "virtiofs", flags, "")
            .with_context(|| format!("mount admitted direct share at {}", share.destination()))?;
        if share.read_only() {
            let target =
                CString::new(target_path).context("direct-share guest destination contains NUL")?;
            let mut status = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
            if unsafe { libc::statvfs(target.as_ptr(), status.as_mut_ptr()) } == -1 {
                return Err(io::Error::last_os_error())
                    .context("inspect read-only direct-share mount");
            }
            let status = unsafe { status.assume_init() };
            ensure!(
                status.f_flag & libc::ST_RDONLY != 0,
                "direct-share mount is not read-only"
            );
        }
        if !share.vm_only().is_empty() {
            kept.push(vm_only::admit_share(
                &workspace,
                relative,
                target_path,
                share,
            )?);
        }
    }
    if kept.is_empty() {
        return Ok(None);
    }
    vm_only::Keeper::bind_at_boot(kept, identity.uid, identity.gid).map(Some)
}

fn mount_skill_snapshots(seed: &Seed, workspace: &WorkspacePlan) -> Result<()> {
    let expected = seed.skill_snapshot_sha256();
    let metadata = match fs::symlink_metadata(SKILL_SNAPSHOT_PLAN_PATH) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect immutable skill snapshot plan"),
    };
    let (expected, metadata) = match (expected, metadata, workspace.skills_selected) {
        (None, None, false) => return Ok(()),
        (Some(expected), Some(metadata), true) => (expected, metadata),
        _ => bail!("skill snapshot plan does not match the selected project and seed binding"),
    };
    ensure!(
        metadata.file_type().is_file()
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= MAX_SKILL_SNAPSHOT_PLAN_BYTES as u64,
        "immutable skill snapshot plan metadata is invalid"
    );
    let bytes = read_bounded(
        Path::new(SKILL_SNAPSHOT_PLAN_PATH),
        MAX_SKILL_SNAPSHOT_PLAN_BYTES + 1,
    )
    .context("read immutable skill snapshot plan")?;
    ensure!(
        Sha256Value::calculate(&bytes) == expected,
        "skill snapshot plan differs from its seed binding"
    );
    let plan = SkillSnapshotPlan::decode_canonical(&bytes)
        .context("validate immutable skill snapshot plan")?;
    ensure!(
        plan.project_sha256() == workspace.project_sha256,
        "skill snapshot project identity differs from the sealed workspace plan"
    );

    let content_root = rustix::fs::open(
        SKILL_SNAPSHOT_CONTENT_PATH,
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
    )
    .context("open immutable skill snapshot content root")?;
    let home_root = rustix::fs::open(
        HOME_MERGED_PATH,
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
    )
    .context("open persistent workspace home projection")?;
    let codex_root = rustix::fs::open(
        PERSISTENT_CODEX_HOME_PATH,
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
    )
    .context("open persistent Codex home projection")?;

    for skill in plan.skills() {
        let source = rustix::fs::openat2(
            &content_root,
            Path::new(skill.digest()),
            RustixOFlags::RDONLY
                | RustixOFlags::DIRECTORY
                | RustixOFlags::CLOEXEC
                | RustixOFlags::NOFOLLOW,
            RustixMode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_XDEV,
        )
        .context("open digest-addressed immutable skill snapshot")?;
        for projection in skill.projections() {
            let (root, root_path) = match projection.root() {
                SkillProjectionRoot::UserHome => (&home_root, HOME_MERGED_PATH),
                SkillProjectionRoot::CodexHome => (&codex_root, PERSISTENT_CODEX_HOME_PATH),
            };
            let target_path = Path::new(root_path).join(projection.relative_path());
            let target = create_projection_directory(
                root,
                Path::new(projection.relative_path()),
                workspace.identity.uid,
                workspace.identity.gid,
            )?;
            bind_mount_fd_read_only(&source, &target, &target_path).with_context(|| {
                format!(
                    "project immutable skill for agent {} at {}",
                    projection.agent(),
                    projection.relative_path()
                )
            })?;
        }
    }
    Ok(())
}

fn create_projection_directory(
    root: &OwnedFd,
    relative: &Path,
    uid: u32,
    gid: u32,
) -> Result<OwnedFd> {
    let mut directory = rustix::fs::openat2(
        root,
        Path::new("."),
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
    )
    .context("reopen skill projection root")?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            bail!("skill projection path is not relative and normalized");
        };
        match rustix::fs::mkdirat(&directory, name, RustixMode::from_raw_mode(0o700)) {
            Ok(()) | Err(RustixErrno::EXIST) => {}
            Err(error) => return Err(error).context("create confined skill projection directory"),
        }
        let next = rustix::fs::openat2(
            &directory,
            Path::new(name),
            RustixOFlags::RDONLY
                | RustixOFlags::DIRECTORY
                | RustixOFlags::CLOEXEC
                | RustixOFlags::NOFOLLOW,
            RustixMode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_XDEV,
        )
        .context("open confined skill projection directory")?;
        rustix::fs::fchown(
            &next,
            Some(rustix::fs::Uid::from_raw(uid)),
            Some(rustix::fs::Gid::from_raw(gid)),
        )
        .context("set skill projection directory ownership")?;
        rustix::fs::fchmod(&next, RustixMode::from_raw_mode(0o700))
            .context("set skill projection directory mode")?;
        directory = next;
    }
    Ok(directory)
}

fn bind_mount_fd_read_only(source: &OwnedFd, target: &OwnedFd, target_path: &Path) -> Result<()> {
    let source = format!("/proc/self/fd/{}", source.as_raw_fd());
    let target_fd = format!("/proc/self/fd/{}", target.as_raw_fd());
    mount_fs(&source, &target_fd, "none", libc::MS_BIND, "")
        .context("bind immutable skill snapshot")?;
    let target = target_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("immutable skill projection path is not UTF-8"))?;
    // Linux resolves the descriptor opened before the overmount back to the
    // underlying directory, so MS_REMOUNT through target_fd fails with EINVAL.
    // No untrusted guest process exists yet, and target_path was assembled
    // from a fixed root plus a canonical plan path whose components were all
    // opened without following links above.
    mount_fs(
        &source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        "",
    )
    .context("remount immutable skill snapshot read-only")?;
    let target =
        CString::new(target.as_bytes()).context("immutable skill projection path contains NUL")?;
    let mut status = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::statvfs(target.as_ptr(), status.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error()).context("inspect immutable skill projection");
    }
    let status = unsafe { status.assume_init() };
    ensure!(
        status.f_flag & (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV)
            == (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV),
        "immutable skill projection lacks required mount confinement"
    );
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::with_capacity(limit.min(4096));
    Read::by_ref(&mut file)
        .take(limit as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn mount_minimal_filesystems() -> Result<()> {
    create_dir(Path::new("/dev"), 0o755)?;
    mount_fs(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        "mode=0755",
    )?;
    create_dir(Path::new("/proc"), 0o555)?;
    mount_fs(
        "proc",
        "/proc",
        "proc",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    )?;
    create_dir(Path::new("/sys"), 0o555)?;
    mount_fs(
        "sysfs",
        "/sys",
        "sysfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    )?;
    create_dir(Path::new("/dev/pts"), 0o755)?;
    mount_fs(
        "devpts",
        "/dev/pts",
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        "newinstance,ptmxmode=0666,mode=0620",
    )?;
    create_dir(Path::new("/dev/shm"), 0o1777)?;
    create_dir(Path::new("/run"), 0o755)?;
    mount_fs(
        "tmpfs",
        "/run",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0755,size=32m",
    )?;
    create_dir(Path::new("/tmp"), 0o1777)?;
    replace_ptmx_link()?;
    create_symlink("/proc/self/fd", "/dev/fd")?;
    create_symlink("/proc/self/fd/0", "/dev/stdin")?;
    create_symlink("/proc/self/fd/1", "/dev/stdout")?;
    create_symlink("/proc/self/fd/2", "/dev/stderr")?;
    Ok(())
}

fn mount_workspace_cgroups() -> Result<()> {
    let root =
        fs::symlink_metadata(CGROUP_ROOT_PATH).context("inspect kernel cgroup mountpoint")?;
    ensure!(
        root.file_type().is_dir(),
        "kernel cgroup mountpoint is not a directory"
    );
    mount_fs(
        "codewire-cgroup-root",
        CGROUP_ROOT_PATH,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0755,size=1m",
    )
    .context("mount private cgroup root")?;
    create_dir(Path::new(CGROUP_HIERARCHY_PATH), 0o755)?;
    // Mount the cgroup v1 controllers required by `runc` (`devices`),
    // `WorkloadCgroup` (`freezer`, `pids`), and guest-local `dockerd` (`cpu`,
    // `cpuacct`) so remaining controllers (`memory`, `io`, `cpuset`, etc.)
    // stay free for the delegated cgroup v2 hierarchy inside non-confidential
    // standard VMs.
    mount_fs(
        "codewire",
        CGROUP_HIERARCHY_PATH,
        "cgroup",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        WORKLOAD_CGROUP_V1_CONTROLLERS,
    )
    .context("mount private cgroup v1 hierarchy")?;
    let mut statistics: libc::statfs = unsafe { std::mem::zeroed() };
    let hierarchy = CString::new(CGROUP_HIERARCHY_PATH).expect("static path has no NUL");
    if unsafe { libc::statfs(hierarchy.as_ptr(), &mut statistics) } == -1 {
        return Err(io::Error::last_os_error()).context("inspect private cgroup hierarchy");
    }
    ensure!(
        statistics.f_type as u64 == libc::CGROUP_SUPER_MAGIC as u64,
        "private cgroup hierarchy has the wrong filesystem type"
    );
    for required in ["cgroup.procs", "devices.list"] {
        let path = Path::new(CGROUP_HIERARCHY_PATH).join(required);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect required cgroup file {}", path.display()))?;
        ensure!(
            metadata.file_type().is_file(),
            "required cgroup path is not a regular control file"
        );
    }
    // The workspace container, dockerd and every Docker container run under
    // this one parent, so a VM checkpoint can freeze the whole workload and
    // the guest enforces the workload's process ceiling (#5384) while
    // Codewire's own guest services stay outside it and keep running.
    crate::workload_cgroup::WorkloadCgroup::create(Path::new(CGROUP_HIERARCHY_PATH))?;
    Ok(())
}

const STATE_MOUNT_FLAGS: libc::c_ulong =
    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME;

fn mount_state(device: &Path) -> Result<()> {
    mount_state_at(device, Path::new(STATE_MOUNT_PATH), mount_fs)
}

fn mount_state_at<F>(device: &Path, target: &Path, mut mount: F) -> Result<()>
where
    F: FnMut(&str, &str, &str, libc::c_ulong, &str) -> Result<()>,
{
    create_dir(target, 0o700)?;
    let device = device
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("state disk path is not UTF-8"))?;
    let target = target
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("state mount path is not UTF-8"))?;
    mount(
        device,
        target,
        "ext4",
        STATE_MOUNT_FLAGS,
        "errors=remount-ro",
    )
    .context("mount persistent state disk")
}

fn mount_docker_data(device: &Path) -> Result<()> {
    create_dir(Path::new("/var"), 0o755)?;
    create_dir(Path::new("/var/lib"), 0o755)?;
    create_dir(Path::new(DOCKER_DATA_PATH), 0o700)?;
    let device = device
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Docker data disk path is not UTF-8"))?;
    mount_fs(
        device,
        DOCKER_DATA_PATH,
        "ext4",
        libc::MS_NOATIME | libc::MS_NODIRATIME,
        "errors=remount-ro",
    )
    .context("mount dedicated Docker data disk")
}

fn mount_root_generation(device: &Path) -> Result<()> {
    create_dir(Path::new(ROOT_MOUNT_PATH), 0o700)?;
    let device = device
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("root generation disk path is not UTF-8"))?;
    mount_fs(
        device,
        ROOT_MOUNT_PATH,
        "ext4",
        STATE_MOUNT_FLAGS,
        "errors=remount-ro",
    )
    .context("mount root generation disk")
}

/// Unified 1-disk layout (#7265): bind-mounts `/state/generations/<gen>` onto
/// `/generation` with `nosuid,nodev` so the root overlay upper/work, `/tmp`
/// backing, and generation metadata share the unified ext4 disk headroom.
fn mount_unified_root_generation(root_generation: &str) -> Result<()> {
    mount_unified_root_generation_at(
        Path::new(UNIFIED_GENERATIONS_PATH),
        root_generation,
        Path::new(ROOT_MOUNT_PATH),
        mount_fs,
    )
}

fn mount_unified_root_generation_at<F>(
    generations_root: &Path,
    root_generation: &str,
    target_mount: &Path,
    mut mount: F,
) -> Result<()>
where
    F: FnMut(&str, &str, &str, libc::c_ulong, &str) -> Result<()>,
{
    ensure!(
        root_generation.len() == 64
            && root_generation
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "unified root generation identifier is invalid"
    );
    create_dir(generations_root, 0o700)?;
    let backing = generations_root.join(root_generation);
    create_dir(&backing, 0o700)?;
    create_dir(target_mount, 0o700)?;
    let source = backing
        .to_str()
        .context("unified root generation path is not UTF-8")?;
    let target = target_mount
        .to_str()
        .context("root generation mount path is not UTF-8")?;
    mount(source, target, "none", libc::MS_BIND, "")
        .context("bind unified root generation directory")?;
    mount(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | STATE_MOUNT_FLAGS,
        "",
    )
    .context("confine unified root generation bind mount")
}

/// Unified 1-disk layout (#7265): bind-mounts `/state/docker` onto
/// `/var/lib/docker`, clearing `nosuid,nodev` on that mountpoint to match
/// legacy `mount_docker_data` while sharing the unified ext4 disk headroom.
fn mount_unified_docker_data() -> Result<()> {
    create_dir(Path::new("/var"), 0o755)?;
    create_dir(Path::new("/var/lib"), 0o755)?;
    mount_unified_docker_data_at(
        Path::new(UNIFIED_DOCKER_DATA_PATH),
        Path::new(DOCKER_DATA_PATH),
        mount_fs,
    )
}

fn mount_unified_docker_data_at<F>(backing: &Path, target_mount: &Path, mut mount: F) -> Result<()>
where
    F: FnMut(&str, &str, &str, libc::c_ulong, &str) -> Result<()>,
{
    create_dir(backing, 0o700)?;
    create_dir(target_mount, 0o700)?;
    let source = backing
        .to_str()
        .context("unified Docker data path is not UTF-8")?;
    let target = target_mount
        .to_str()
        .context("Docker data mount path is not UTF-8")?;
    mount(source, target, "none", libc::MS_BIND, "")
        .context("bind unified Docker data directory")?;
    mount(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOATIME | libc::MS_NODIRATIME,
        "",
    )
    .context("configure unified Docker data bind mount flags")
}

fn start_boot_progress(seed: &Seed, initial_stage: GuestBootStage) -> Result<()> {
    let initial = BootProgressSnapshot {
        sequence: 1,
        stage: initial_stage,
    };
    let (progress_tx, progress_rx) = watch::channel(initial);
    let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
    // The progress server and the checkpoint hook read this boot's identity
    // from one cell, which a resume from a VM checkpoint replaces.
    checkpoint::install_identity(seed)?;
    thread::Builder::new()
        .name("codewire-guest-progress".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let runtime = match runtime {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                // Tokio's AF_VSOCK listener registers with the current I/O
                // driver while binding, so construct it inside this runtime.
                let listener =
                    VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, GUEST_PROGRESS_VSOCK_PORT));
                let listener = match listener {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                serve_boot_progress(listener, progress_rx).await;
            });
        })
        .context("spawn guest progress server")?;
    ready_rx
        .recv_timeout(PROGRESS_REQUEST_TIMEOUT)
        .context("wait for guest progress listener")??;
    BOOT_PROGRESS
        .set(progress_tx)
        .map_err(|_| anyhow::anyhow!("guest progress sender is already installed"))?;
    Ok(())
}

async fn serve_boot_progress(
    listener: VsockListener,
    progress: watch::Receiver<BootProgressSnapshot>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        if !is_host_cid(peer.cid()) {
            continue;
        }
        // Each connection uses the identity current when it was accepted.
        let Ok((vm_id, generation, token)) = checkpoint::with_identity(|identity| {
            (identity.vm_id, identity.generation, identity.token.clone())
        }) else {
            continue;
        };
        let _ = serve_boot_progress_connection(
            stream,
            vm_id,
            generation,
            token.as_str(),
            progress.clone(),
        )
        .await;
    }
}

async fn serve_boot_progress_connection(
    mut stream: VsockStream,
    vm_id: uuid::Uuid,
    generation: u64,
    token: &str,
    mut progress: watch::Receiver<BootProgressSnapshot>,
) -> Result<()> {
    let mut request = [0_u8; PROGRESS_REQUEST_LEN];
    tokio::time::timeout(
        PROGRESS_REQUEST_TIMEOUT,
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut request),
    )
    .await
    .context("guest progress request timed out")?
    .context("read guest progress request")?;
    if &request[..8] == crate::setup_log::SETUP_LOG_REQUEST_MAGIC {
        return setup_capture::serve_setup_log_connection(
            stream, &request, vm_id, generation, token,
        )
        .await;
    }
    let request = ProgressRequest::decode(&request).context("decode guest progress request")?;
    ensure!(
        request.vm_id == vm_id && request.generation == generation,
        "guest progress request identity mismatch"
    );

    loop {
        let snapshot = *progress.borrow_and_update();
        let frame = ProgressFrame {
            vm_id,
            generation,
            sequence: snapshot.sequence,
            stage: snapshot.stage,
        }
        .encode(&request.challenge, token)
        .context("encode authenticated guest progress")?;
        debug_assert_eq!(frame.len(), PROGRESS_FRAME_LEN);
        tokio::io::AsyncWriteExt::write_all(&mut stream, &frame)
            .await
            .context("write authenticated guest progress")?;
        tokio::io::AsyncWriteExt::flush(&mut stream)
            .await
            .context("flush guest progress")?;
        PROGRESS_SERVED.fetch_max(snapshot.sequence, Ordering::Release);
        if snapshot.stage.is_terminal() {
            return Ok(());
        }
        progress
            .changed()
            .await
            .context("guest progress publisher closed")?;
    }
}

fn record_boot_stage(stage: &'static str) -> Result<()> {
    ensure!(
        !stage.is_empty()
            && stage.len() <= 32
            && stage
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
        "guest boot stage is invalid"
    );
    let progress_stage = GuestBootStage::from_persisted(stage)
        .ok_or_else(|| anyhow::anyhow!("guest boot stage is outside the progress allowlist"))?;
    let mut value = stage.as_bytes().to_vec();
    value.push(b'\n');
    write_durable(Path::new(BOOT_STAGE_PATH), &value, 0o600)
        .context("persist bounded guest boot stage")?;
    if let Some(progress) = BOOT_PROGRESS.get() {
        let previous = *progress.borrow();
        if previous.stage != progress_stage {
            let sequence = previous
                .sequence
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("guest progress sequence overflow"))?;
            progress.send_replace(BootProgressSnapshot {
                sequence,
                stage: progress_stage,
            });
        }
    }
    Ok(())
}

fn record_network_status(status: &'static str) -> Result<()> {
    ensure!(
        NETWORK_STATUS_VALUES.contains(&status),
        "guest network status is outside the fixed allowlist"
    );
    let mut value = status.as_bytes().to_vec();
    value.push(b'\n');
    write_durable(Path::new(NETWORK_STATUS_PATH), &value, 0o600)
        .context("persist bounded guest network status")
}

fn record_network_agent_failure(fallback: &'static str) -> Result<()> {
    debug_assert!(
        fallback == NETWORK_AGENT_GENERIC_FAILURE_STAGE
            || fallback == NETWORK_AGENT_HOST_FAILURE_STAGE
    );
    let persisted = read_bounded(Path::new(BOOT_STAGE_PATH), 34)
        .ok()
        .and_then(|bytes| {
            let value = bytes.strip_suffix(b"\n")?;
            let value = std::str::from_utf8(value).ok()?;
            NETWORK_AGENT_FAILURE_STAGES
                .iter()
                .copied()
                .find(|candidate| *candidate == value)
        })
        .unwrap_or(fallback);
    record_boot_stage(persisted)
}

fn setup_content_failure_stage(error: &SetupContentError) -> &'static str {
    match error {
        SetupContentError::InvalidFraming => "setup-invalid-framing",
        SetupContentError::NonZeroPadding => "setup-nonzero-padding",
        SetupContentError::TruncatedObject => "setup-truncated-object",
        SetupContentError::ObjectDigestMismatch => "setup-object-digest",
        SetupContentError::LayerDiffIdMismatch => "setup-layer-diffid",
        SetupContentError::LayerExpansionLimit => "setup-layer-expansion",
        SetupContentError::ImageExpansionLimit => "setup-image-expansion",
        SetupContentError::Archive(error) => match error {
            ArchiveError::ExpansionLimit => "setup-tar-expansion",
            ArchiveError::MetadataReadLimit => "setup-tar-metadata-limit",
            ArchiveError::InvalidTar => "setup-tar-invalid",
            ArchiveError::InvalidRootEntry => "setup-tar-root-entry",
            ArchiveError::PathLengthLimit => "setup-tar-path-length",
            ArchiveError::AbsolutePath => "setup-tar-absolute-path",
            ArchiveError::NulPathByte => "setup-tar-path-nul",
            ArchiveError::EmptyPathComponent => "setup-tar-empty-component",
            ArchiveError::ParentPathComponent => "setup-tar-parent-component",
            ArchiveError::PathComponentLengthLimit => "setup-tar-component-length",
            ArchiveError::PathComponentLimit => "setup-tar-component-limit",
            ArchiveError::EmptyLinkPath => "setup-tar-empty-hardlink",
            ArchiveError::EmptySymlinkTarget => "setup-tar-empty-symlink",
            ArchiveError::NulSymlinkTarget => "setup-tar-symlink-nul",
            ArchiveError::DuplicatePath => "setup-tar-duplicate-path",
            ArchiveError::PathTypeConflict => "setup-tar-path-conflict",
            ArchiveError::InvalidMetadata => "setup-tar-invalid-metadata",
            ArchiveError::InvalidPax => "setup-tar-invalid-pax",
            ArchiveError::UnsupportedPax => "setup-tar-unsupported-pax",
            ArchiveError::UnsupportedXattr => "setup-tar-unsupported-xattr",
            ArchiveError::InvalidXattr => "setup-tar-invalid-xattr",
            ArchiveError::UnsupportedSparse => "setup-tar-unsupported-sparse",
            ArchiveError::UnsupportedEntryType => "setup-tar-unsupported-inode",
            ArchiveError::InvalidWhiteout => "setup-tar-invalid-whiteout",
            ArchiveError::LayerEntryLimit => "setup-tar-layer-entry-limit",
            ArchiveError::ImageEntryLimit => "setup-tar-image-entry-limit",
            ArchiveError::PathBudgetLimit => "setup-tar-path-budget",
            ArchiveError::WhiteoutBudgetLimit => "setup-tar-whiteout-budget",
            ArchiveError::TrailingData => "setup-tar-trailing-data",
        },
        SetupContentError::Read(_) => "setup-content-read",
    }
}

fn setup_apply_failure_stage(error: &SetupApplyError) -> &'static str {
    match error {
        SetupApplyError::Capability(_) => "setup-apply-capability",
        SetupApplyError::Archive(_) => "setup-apply-archive",
        SetupApplyError::InvalidVerifiedState
        | SetupApplyError::CompletionMismatch
        | SetupApplyError::GenerationIncomplete
        | SetupApplyError::TruncatedLayerObject
        | SetupApplyError::TruncatedEntryData
        | SetupApplyError::EntryDataNotConsumed
        | SetupApplyError::ReplayMismatch
        | SetupApplyError::InvalidHardlinkTarget
        | SetupApplyError::RemovalLimit
        | SetupApplyError::Io { .. }
        | SetupApplyError::Fs { .. } => "setup-apply-failed",
    }
}

fn create_state_layout() -> Result<()> {
    for (path, mode) in [
        (CONTROL_PATH, 0o700),
        (PERSISTENT_WORKSPACE_PATH, 0o700),
        (PERSISTENT_HOME_PATH, 0o700),
        (PERSISTENT_HOME_WORK_PATH, 0o700),
        (PERSISTENT_AGENT_HOMES_PATH, 0o700),
        (PERSISTENT_CODEX_HOME_PATH, 0o700),
        (PERSISTENT_PROBE_PATH, 0o700),
    ] {
        create_dir(Path::new(path), mode)?;
    }
    // A host-prepared state image can already contain the digest-bound
    // direct-share plan beneath this directory. Restore the trusted runtime
    // owner before capability-dropped guest helpers publish bounded status.
    lchown(Path::new(CONTROL_PATH), 0, 0)?;
    vm_only::create_layout()?;
    File::open(STATE_MOUNT_PATH)
        .context("open state mount for fsync")?
        .sync_all()
        .context("fsync state layout")?;
    Ok(())
}

fn prepare_install_state() -> Result<()> {
    prepare_install_state_at(Path::new(INSTALL_STATE_PATH))
}

fn read_install_state(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .context("open trusted workspace install state")?;
    let metadata = file
        .metadata()
        .context("inspect trusted workspace install state")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.gid() == unsafe { libc::getegid() }
            && metadata.permissions().mode() & 0o777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= WORKSPACE_READY_LIMIT as u64,
        "trusted workspace install state is invalid"
    );
    let mut state = Vec::with_capacity(WORKSPACE_READY_LIMIT);
    file.take((WORKSPACE_READY_LIMIT + 1) as u64)
        .read_to_end(&mut state)
        .context("read trusted workspace install state")?;
    ensure!(
        valid_install_state(&state),
        "trusted workspace install state is invalid"
    );
    Ok(state)
}

fn workspace_install_required(path: &Path, plan: &WorkspacePlan) -> Result<bool> {
    let actual = read_install_state(path)?;
    if actual == install_completion(plan)? {
        return Ok(false);
    }
    ensure!(
        actual == PENDING_INSTALL_STATE,
        "workspace install state does not match its generation plan"
    );
    Ok(true)
}

fn prepare_install_state_at(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_install_state(path).map(|_| ()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_durable(path, PENDING_INSTALL_STATE, 0o400)
                .context("initialize trusted workspace install state")
        }
        Err(error) => Err(error).context("inspect trusted workspace install state"),
    }
}

fn publish_install_completion_at(path: &Path, plan: &WorkspacePlan) -> Result<()> {
    let expected = install_completion(plan)?;
    if !workspace_install_required(path, plan)? {
        return Ok(());
    }
    // This returns only after the marker AND parent directory are synced. A
    // lost acknowledgement can safely rediscover this exact plan on reboot.
    // Failure before the durable write may repeat install side effects; this
    // is not an exactly-once or rollback promise for workspace/home contents.
    write_durable(path, &expected, 0o400).context("publish trusted workspace install completion")
}

fn sync_install_filesystem(path: &Path) -> Result<()> {
    let filesystem = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open workspace install filesystem for sync")?;
    if unsafe { libc::syncfs(filesystem.as_raw_fd()) } == -1 {
        return Err(io::Error::last_os_error()).context("sync workspace install filesystem");
    }
    Ok(())
}

fn complete_workspace_install(
    marker: &Path,
    plan: &WorkspacePlan,
    deadline: Instant,
    canceled: &AtomicBool,
    mut sync_filesystem: impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    ensure_workspace_start_active(deadline, canceled)?;
    if workspace_install_required(marker, plan)? {
        // Order completed foreground installation writes on the owned root
        // and workspace/home filesystems before the success marker. This does
        // not promise durability for external services, direct shares, Docker,
        // or background writers the installer leaves running. syncfs can wait
        // in the kernel; a late return never receives a success acknowledgement.
        for filesystem in [ROOT_MOUNT_PATH, STATE_MOUNT_PATH] {
            ensure_workspace_start_active(deadline, canceled)?;
            sync_filesystem(Path::new(filesystem))?;
        }
        ensure_workspace_start_active(deadline, canceled)?;
        publish_install_completion_at(marker, plan)?;
    }
    ensure_workspace_start_active(deadline, canceled)
}

/// Convergently translate the shared workspace/home owner when a generation
/// changes image identity. A crash or rollback can safely repeat the bounded,
/// no-follow walk; the marker is published only after the filesystem sync.
fn normalize_initial_persistent_ownership(plan: &WorkspacePlan) -> Result<()> {
    let identity = &plan.identity;
    let expected_marker = format!(
        "codewire-workspace-owner-v4 oci {}:{}\n",
        identity.uid, identity.gid,
    );
    match fs::symlink_metadata(WORKSPACE_OWNER_VERSION_PATH) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_file()
                    && metadata.nlink() == 1
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.gid() == unsafe { libc::getegid() }
                    && metadata.permissions().mode() & 0o777 == 0o400
                    && metadata.len() <= 128,
                "persistent workspace ownership marker is invalid"
            );
            let actual = read_bounded(Path::new(WORKSPACE_OWNER_VERSION_PATH), 129)
                .context("read persistent workspace ownership marker")?;
            if actual == expected_marker.as_bytes() {
                return Ok(());
            }
            ensure!(
                valid_workspace_owner_marker(&actual),
                "persistent workspace ownership marker is invalid"
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect persistent workspace ownership marker"),
    }

    let mut pending = vec![
        PathBuf::from(PERSISTENT_WORKSPACE_PATH),
        PathBuf::from(PERSISTENT_HOME_PATH),
        PathBuf::from(PERSISTENT_CODEX_HOME_PATH),
        PathBuf::from(PERSISTENT_PROBE_PATH),
    ];
    // The walk stays on the state disk: it runs before any share is mounted,
    // and refuses to chown through a mount if that order ever changed.
    let state_device = fs::symlink_metadata(STATE_MOUNT_PATH)
        .context("inspect the state disk for the ownership walk")?
        .dev();
    let mut visited = 0_usize;
    while let Some(path) = pending.pop() {
        visited = visited
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("persistent ownership entry count overflowed"))?;
        ensure!(
            visited <= INITIAL_OWNERSHIP_ENTRY_LIMIT,
            "persistent workspace exceeds its initial ownership entry bound"
        );
        let metadata = fs::symlink_metadata(&path).context("inspect persistent workspace entry")?;
        ensure!(
            metadata.dev() == state_device,
            "persistent workspace ownership walk reached another filesystem"
        );
        let kind = metadata.file_type();
        ensure!(
            kind.is_dir()
                || kind.is_file()
                || kind.is_symlink()
                || kind.is_fifo()
                || kind.is_socket(),
            "persistent workspace contains a forbidden inode type"
        );
        lchown(&path, identity.uid, identity.gid)?;
        if kind.is_dir() {
            for entry in fs::read_dir(&path).context("read persistent workspace directory")? {
                ensure!(
                    visited.saturating_add(pending.len()) < INITIAL_OWNERSHIP_ENTRY_LIMIT,
                    "persistent workspace exceeds its initial ownership entry bound"
                );
                pending.push(entry.context("read persistent workspace entry")?.path());
            }
        }
    }

    let state = File::open(STATE_MOUNT_PATH).context("open state filesystem for ownership sync")?;
    if unsafe { libc::syncfs(state.as_raw_fd()) } == -1 {
        return Err(io::Error::last_os_error()).context("sync persistent workspace ownership");
    }
    write_durable(
        Path::new(WORKSPACE_OWNER_VERSION_PATH),
        expected_marker.as_bytes(),
        0o400,
    )
    .context("publish persistent workspace ownership marker")
}

fn valid_workspace_owner_marker(bytes: &[u8]) -> bool {
    let Some(body) = bytes
        .strip_prefix(b"codewire-workspace-owner-v4 oci ")
        .or_else(|| bytes.strip_prefix(b"codewire-workspace-owner-v3 oci "))
        .and_then(|value| value.strip_suffix(b"\n"))
        .and_then(|value| std::str::from_utf8(value).ok())
    else {
        return false;
    };
    let Some((uid, gid)) = body.split_once(':') else {
        return false;
    };
    let canonical_id = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && (value == "0" || !value.starts_with('0'))
            && value.parse::<u32>().is_ok()
    };
    canonical_id(uid) && canonical_id(gid)
}

fn prepare_codex_projection(plan: &WorkspacePlan, seed: &Seed) -> Result<()> {
    let interception = interception::from_seed(seed);
    prepare_codex_projection_at(
        Path::new(PERSISTENT_CODEX_HOME_PATH),
        plan,
        seed.managed_credential_clients(),
        interception.as_ref(),
    )
}

fn prepare_codex_projection_at(
    root: &Path,
    plan: &WorkspacePlan,
    clients: codewire_access::ManagedCredentialClients,
    interception: Option<&codewire_access::Interception>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(root).context("inspect persistent Codex home")?;
    ensure!(
        metadata.file_type().is_dir()
            && metadata.uid() == plan.identity.uid
            && metadata.gid() == plan.identity.gid
            && metadata.permissions().mode() & 0o777 == 0o700,
        "persistent Codex home is invalid"
    );
    let path = root.join(codewire_access::CODEX_CONFIG_FILE_NAME);
    let Some(projection) = clients
        .for_placement_intercepted(
            codewire_access::ManagedCredentialClientPlacement::Native,
            interception,
        )
        .codex
    else {
        // This exact managed config is Codewire-owned. Unlink never follows a
        // workload-created symlink, and preserves all other Codex state/skills.
        match fs::remove_file(&path) {
            Ok(()) => File::open(root)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("clear managed Codex configuration"),
        }
        return Ok(());
    };
    write_durable(&path, projection.config_toml().as_bytes(), 0o600)
        .context("publish credential-free Codex provider projection")?;
    lchown(&path, plan.identity.uid, plan.identity.gid)?;
    let metadata = fs::symlink_metadata(&path).context("inspect projected Codex config")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == plan.identity.uid
            && metadata.gid() == plan.identity.gid
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.nlink() == 1
            && metadata.len() == projection.config_toml().len() as u64,
        "projected Codex config metadata is invalid"
    );
    let actual = read_bounded(&path, projection.config_toml().len().saturating_add(1))
        .context("verify projected Codex config")?;
    ensure!(
        actual == projection.config_toml().as_bytes(),
        "projected Codex config changed"
    );
    File::open(&path)
        .context("open projected Codex config for sync")?
        .sync_all()
        .context("sync projected Codex config ownership")?;
    File::open(root)
        .context("open persistent Codex home for sync")?
        .sync_all()
        .context("sync persistent Codex home")
}

fn lchown(path: &Path, uid: libc::uid_t, gid: libc::gid_t) -> Result<()> {
    let path_bytes = CString::new(path.as_os_str().as_bytes())
        .context("persistent workspace path contains NUL")?;
    if unsafe { libc::lchown(path_bytes.as_ptr(), uid, gid) } == -1 {
        return Err(io::Error::last_os_error()).context("normalize persistent workspace owner");
    }
    Ok(())
}

fn expose_persistent_layout(plan: &WorkspacePlan) -> Result<()> {
    create_dir(Path::new(WORKSPACE_PATH), 0o700)?;
    let home = Path::new(&plan.identity.home);
    let home_parent = home
        .parent()
        .ok_or_else(|| anyhow::anyhow!("workspace home has no parent"))?;
    if home_parent != Path::new("/") {
        create_dir(home_parent, 0o755)?;
    }
    create_dir(home, 0o700)?;
    // Recursive, so init's /workspace (the daemon's file API and Docker's
    // view) holds the direct shares and their kept folders, as the
    // workload's rbind does (#4025).
    bind_mount_tree(PERSISTENT_WORKSPACE_PATH, WORKSPACE_PATH)?;

    let relative_home = home
        .strip_prefix("/")
        .map_err(|_| anyhow::anyhow!("workspace home is not absolute"))?;
    let image_home = Path::new(root_lower_path()).join(relative_home);
    let lower = if confined_image_directory_exists(relative_home)? {
        image_home
    } else {
        create_dir(Path::new(EMPTY_HOME_LOWER_PATH), 0o755)?;
        PathBuf::from(EMPTY_HOME_LOWER_PATH)
    };
    create_dir(Path::new(HOME_MERGED_PATH), 0o700)?;
    mount_fs(
        "overlay",
        HOME_MERGED_PATH,
        "overlay",
        libc::MS_NOSUID | libc::MS_NODEV,
        &persistent_home_overlay_options(&lower),
    )
    .context("mount persistent workspace home overlay")?;
    bind_mount(HOME_MERGED_PATH, &plan.identity.home)?;
    workspace_tmp::prepare_workspace_tmp()
}

fn persistent_home_overlay_options(lower: &Path) -> String {
    // A workspace update replaces the admitted root filesystem while retaining
    // the persistent home upper/work directories. Overlay origin, metadata-only
    // copy-up, redirect, and inode-index features bind upper data to a specific
    // lower tree, so pin them off for this deliberately changing-lower mount.
    format!(
        "lowerdir={},upperdir={PERSISTENT_HOME_PATH},workdir={PERSISTENT_HOME_WORK_PATH},index=off,metacopy=off,redirect_dir=off,xino=off,nfs_export=off",
        lower.display()
    )
}

fn confined_image_directory_exists(relative: &Path) -> Result<bool> {
    let root = rustix::fs::open(
        root_lower_path(),
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
    )
    .context("open OCI lower root for confined home inspection")?;
    let descriptor = match rustix::fs::openat2(
        &root,
        relative,
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::CLOEXEC
            | RustixOFlags::NOFOLLOW,
        RustixMode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    ) {
        Ok(descriptor) => descriptor,
        Err(RustixErrno::NOENT) => return Ok(false),
        Err(error) => return Err(error).context("open confined OCI image home"),
    };
    let stat = rustix::fs::fstat(&descriptor).context("inspect confined OCI image home")?;
    ensure!(
        RustixFileType::from_raw_mode(stat.st_mode) == RustixFileType::Directory,
        "OCI image home is not a directory"
    );
    Ok(true)
}

fn prepare_container_control(
    seed: &Seed,
    workspace_identity: &WorkspaceIdentity,
) -> Result<UnixDatagram> {
    for (path, mode) in [
        ("/run/codewire", 0o700),
        (RUNC_STATE_PATH, 0o700),
        (RUNC_PROCESS_PATH, 0o700),
        (CONTAINER_CONTROL_PATH, 0o700),
        (LOCAL_IDENTITY_RUN_PATH, 0o755),
    ] {
        create_dir(Path::new(path), mode)?;
    }
    mount_fs(
        "tmpfs",
        LOCAL_IDENTITY_RUN_PATH,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0755,size=4m",
    )
    .context("mount memory-backed local identity directory")?;

    let identity = GuestIdentity::from_seed(seed);
    identity.validate()?;
    let identity_bytes = serde_json::to_vec(&identity).context("encode guest identity metadata")?;
    write_durable(Path::new(CONTAINER_IDENTITY_PATH), &identity_bytes, 0o400)
        .context("publish guest identity metadata")?;
    write_durable(
        Path::new(CONTAINER_MACHINE_ID_PATH),
        identity.machine_id().as_bytes(),
        0o444,
    )
    .context("publish environment-specific machine identity")?;
    publish_container_hostname(Path::new(CONTAINER_HOSTNAME_PATH))?;
    publish_container_hosts(Path::new(CONTAINER_HOSTS_PATH))?;
    write_durable(
        Path::new(CONTAINER_RESOLV_CONF_PATH),
        format!("nameserver {NETWORK_GATEWAY_ADDRESS}\noptions timeout:2 attempts:3\n").as_bytes(),
        0o444,
    )
    .context("publish isolated workspace resolver configuration")?;
    lchown(
        Path::new(CONTAINER_IDENTITY_PATH),
        workspace_identity.uid,
        workspace_identity.gid,
    )?;

    let socket_path = Path::new(CONTAINER_POWEROFF_SOCKET);
    match fs::symlink_metadata(socket_path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(socket_path).context("remove stale guest poweroff socket")?;
        }
        Ok(_) => bail!("guest poweroff path contains an unexpected object"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect guest poweroff socket"),
    }
    let socket = UnixDatagram::bind(socket_path).context("bind guest poweroff socket")?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .context("confine guest poweroff socket")?;
    lchown(socket_path, workspace_identity.uid, workspace_identity.gid)?;
    lchown(
        Path::new(CONTAINER_CONTROL_PATH),
        workspace_identity.uid,
        workspace_identity.gid,
    )?;
    socket
        .set_nonblocking(true)
        .context("make guest poweroff socket nonblocking")?;
    Ok(socket)
}

fn publish_container_hostname(path: &Path) -> Result<()> {
    write_durable(path, format!("{CONTAINER_HOSTNAME}\n").as_bytes(), 0o444)
        .context("publish isolated workspace hostname")
}

fn publish_container_hosts(path: &Path) -> Result<()> {
    // OCI sets the hostname but does not synthesize /etc/hosts. The runtime
    // owns both this name and the isolated interface address; resolving the
    // container's own identity must not consume an upstream DNS transaction.
    // No provider names, host-machine entries, or image-supplied aliases cross
    // this boundary.
    let (address, _) = NETWORK_GUEST_ADDRESS
        .split_once('/')
        .expect("the guest interface address includes its prefix");
    let hosts = format!("127.0.0.1 localhost\n{address} {CONTAINER_HOSTNAME}\n");
    write_durable(path, hosts.as_bytes(), 0o444)
        .context("publish isolated workspace hostname mapping")
}

fn prepare_docker_runtime(seed: &Seed, workspace_identity: &WorkspaceIdentity) -> Result<()> {
    prepare_docker_runtime_with_enabled(seed.docker_data_disk(), workspace_identity)
}

fn prepare_docker_runtime_with_enabled(
    docker_enabled: bool,
    workspace_identity: &WorkspaceIdentity,
) -> Result<()> {
    create_dir(Path::new(DOCKER_RUNTIME_PATH), 0o750)?;
    lchown(
        Path::new(DOCKER_RUNTIME_PATH),
        unsafe { libc::geteuid() },
        workspace_identity.gid,
    )?;
    if !docker_enabled {
        return Ok(());
    }
    create_dir(Path::new("/etc"), 0o755)?;
    write_durable(
        Path::new("/etc/resolv.conf"),
        format!("nameserver {NETWORK_GATEWAY_ADDRESS}\noptions timeout:2 attempts:3\n").as_bytes(),
        0o444,
    )
    .context("publish isolated Docker resolver configuration")
}

struct GuestNetworkAgent {
    child: Option<std::process::Child>,
    readiness: UnixStream,
}

impl GuestNetworkAgent {
    fn wait_for_host(&mut self) -> Result<()> {
        wait_for_network_agent_message(
            &mut self.readiness,
            NETWORK_AGENT_HOST_READY,
            NETWORK_AGENT_HOST_TIMEOUT,
        )
    }

    fn pid(&self) -> Result<u32> {
        self.child
            .as_ref()
            .map(std::process::Child::id)
            .ok_or_else(|| anyhow::anyhow!("guest network agent child is absent"))
    }

    fn into_child(mut self) -> Result<std::process::Child> {
        self.child
            .take()
            .ok_or_else(|| anyhow::anyhow!("guest network agent child is absent"))
    }
}

impl Drop for GuestNetworkAgent {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Sets up the guest network namespace(s) for a workspace boot. In broker-mode
/// hosted Sandbox VMs (`codewire.hosted_broker=1`), `network-agent` (`eth0`) is
/// isolated in `/run/codewire/netns/platform` and a distinct fresh namespace is
/// pinned at `/run/codewire/netns/workspace` for `cwegress0` and workloads
/// (#8581). All other boots keep the single shared workspace namespace.
fn spawn_boot_network() -> Result<GuestNetworkAgent> {
    if hosted::broker() {
        let agent = spawn_guest_network_agent_at(PLATFORM_NETWORK_NAMESPACE_PATH)?;
        // Enable vsock child netns isolation after `/run/codewire/netns/platform`
        // so `network-agent` keeps host AF_VSOCK reachability while
        // `/run/codewire/netns/workspace` (and nested namespaces) cannot dial
        // VMADDR_CID_HOST (#8584, #8581).
        vsock_isolation::enable_child_netns_isolation();
        create_isolated_workspace_network_namespace()?;
        Ok(agent)
    } else {
        spawn_guest_network_agent()
    }
}

fn spawn_guest_network_agent() -> Result<GuestNetworkAgent> {
    spawn_guest_network_agent_at(NETWORK_NAMESPACE_PATH)
}

fn spawn_guest_network_agent_at(namespace_path: &str) -> Result<GuestNetworkAgent> {
    create_dir(Path::new(NETWORK_NAMESPACE_DIRECTORY), 0o700)?;
    let namespace = Path::new(namespace_path);
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let namespace_file = options
        .open(namespace)
        .context("create private workspace network namespace mountpoint")?;
    namespace_file
        .sync_all()
        .context("sync workspace network namespace mountpoint")?;
    drop(namespace_file);

    let (readiness, readiness_writer) =
        UnixStream::pair().context("create guest network readiness channel")?;
    readiness
        .set_nonblocking(true)
        .context("make guest network readiness channel nonblocking")?;
    let readiness_fd = readiness_writer.as_raw_fd();
    let expected_parent = unsafe { libc::getpid() };
    let mut command = Command::new(INIT_PATH);
    command
        .arg("network-agent")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                || libc::getppid() != expected_parent
                || libc::unshare(libc::CLONE_NEWNET) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if readiness_fd != NETWORK_AGENT_READY_FD
                && libc::dup2(readiness_fd, NETWORK_AGENT_READY_FD) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(NETWORK_AGENT_READY_FD, libc::F_SETFD, 0) == -1
                || libc::syscall(
                    libc::SYS_close_range,
                    4_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .context("spawn trusted guest network agent")?;
    let mut agent = GuestNetworkAgent {
        child: Some(child),
        readiness,
    };
    drop(readiness_writer);

    let pid = agent
        .child
        .as_ref()
        .map(std::process::Child::id)
        .ok_or_else(|| anyhow::anyhow!("guest network agent PID is absent"))?;
    let source = format!("/proc/{pid}/ns/net");
    let link = fs::read_link(&source).context("inspect guest network agent namespace")?;
    ensure!(
        link.as_os_str().as_bytes().starts_with(b"net:["),
        "guest network agent namespace identity is invalid"
    );
    mount_fs(&source, namespace_path, "none", libc::MS_BIND, "")
        .context("pin guest network namespace")?;
    validate_network_namespace_mount(namespace)?;
    wait_for_network_agent_message(
        &mut agent.readiness,
        NETWORK_AGENT_READY,
        NETWORK_AGENT_START_TIMEOUT,
    )?;
    Ok(agent)
}

/// Creates a fresh Linux network namespace with only loopback up and pins it
/// at [`NETWORK_NAMESPACE_PATH`] so broker-mode workloads never share a
/// network namespace with `eth0` (#8581).
fn create_isolated_workspace_network_namespace() -> Result<()> {
    create_dir(Path::new(NETWORK_NAMESPACE_DIRECTORY), 0o700)?;
    let namespace = Path::new(NETWORK_NAMESPACE_PATH);
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let namespace_file = options
        .open(namespace)
        .context("create isolated workspace network namespace mountpoint")?;
    namespace_file
        .sync_all()
        .context("sync isolated workspace network namespace mountpoint")?;
    drop(namespace_file);

    let (sent, received) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    std::thread::Builder::new()
        .name("codewire-workspace-netns".to_owned())
        .spawn(move || {
            let outcome = (|| -> Result<()> {
                // SAFETY: unshare(CLONE_NEWNET) affects only this dedicated
                // short-lived thread, which exits immediately after pinning.
                if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error())
                        .context("unshare isolated workspace network namespace");
                }
                run_fixed_busybox(&["ip", "link", "set", "dev", "lo", "up"])
                    .context("bring up loopback in isolated workspace network namespace")?;
                mount_fs(
                    "/proc/thread-self/ns/net",
                    NETWORK_NAMESPACE_PATH,
                    "none",
                    libc::MS_BIND,
                    "",
                )
                .context("pin isolated workspace network namespace")?;
                validate_network_namespace_mount(Path::new(NETWORK_NAMESPACE_PATH))
            })();
            // The receiver waits for exactly this one message.
            let _ = sent.send(outcome);
        })
        .context("spawn isolated workspace netns helper thread")?;
    received
        .recv_timeout(NETWORK_AGENT_START_TIMEOUT)
        .context("wait for isolated workspace network namespace creation")?
}

fn validate_network_namespace_mount(path: &Path) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())
        .context("workspace network namespace path contains NUL")?;
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut filesystem) } == -1 {
        return Err(io::Error::last_os_error())
            .context("inspect workspace network namespace mount");
    }
    ensure!(
        filesystem.f_type as u64 == NSFS_MAGIC,
        "workspace network namespace is not an nsfs mount"
    );
    Ok(())
}

fn wait_for_network_agent_message(
    stream: &mut UnixStream,
    expected: &[u8],
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut received = Vec::with_capacity(expected.len());
    while Instant::now() < deadline {
        let mut buffer = [0_u8; 64];
        let remaining = expected.len().saturating_sub(received.len());
        let chunk = remaining.min(buffer.len());
        match stream.read(&mut buffer[..chunk]) {
            Ok(0) => bail!("guest network readiness channel closed early"),
            Ok(length) => {
                received.extend_from_slice(&buffer[..length]);
                ensure!(
                    expected.starts_with(&received),
                    "guest network readiness message is invalid"
                );
                if received == expected {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error).context("read guest network readiness"),
        }
    }
    bail!("guest network readiness timed out")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DockerActivation {
    Disabled,
    Active,
    SkippedMissingTooling,
    MissingToolingError,
}

fn decide_docker_activation(
    docker_data_disk: bool,
    hosted: bool,
    workspace_root: &Path,
) -> DockerActivation {
    if !docker_data_disk {
        return DockerActivation::Disabled;
    }
    if docker_tooling_present(workspace_root) {
        return DockerActivation::Active;
    }
    if hosted {
        DockerActivation::SkippedMissingTooling
    } else {
        DockerActivation::MissingToolingError
    }
}

fn allow_workspace_root(docker_active: bool, systemd_active: bool) -> bool {
    docker_active || systemd_active
}

fn prepare_workspace_generation(
    plan: &WorkspacePlan,
    workload_may_become_root: bool,
) -> Result<()> {
    for (path, mode) in [
        (ROOT_UPPER_PATH, 0o700),
        (ROOT_WORK_PATH, 0o700),
        (ROOT_MERGED_PATH, 0o700),
        (RUNC_BUNDLE_PATH, 0o700),
    ] {
        create_dir(Path::new(path), mode)?;
    }
    let generation = Sha256Value::parse_hex(&plan.root_generation)
        .context("decode sealed OCI root generation")?;
    if image_attach::attached() {
        image_attach::verify_recorded()?;
    } else {
        verify_completed_setup_generation(Path::new(ROOT_MOUNT_PATH), generation)
            .context("validate completed OCI root generation")?;
    }
    let topmost_lower = image_attach::topmost_lower_path(ROOT_LOWER_PATH);
    let lowerdir_option = image_attach::overlay_lowerdir(ROOT_LOWER_PATH);
    let metadata =
        fs::symlink_metadata(&topmost_lower).context("inspect completed OCI lower directory")?;
    ensure!(
        metadata.file_type().is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.gid() == unsafe { libc::getegid() }
            && metadata.permissions().mode() & 0o777 == OCI_LOWER_ROOT_MODE,
        "completed OCI lower directory is invalid"
    );

    inherit_root_directory_metadata(Path::new(&topmost_lower), Path::new(ROOT_UPPER_PATH))?;

    mount_fs(
        "overlay",
        ROOT_MERGED_PATH,
        "overlay",
        root_overlay_flags(workload_may_become_root),
        &format!("lowerdir={lowerdir_option},upperdir={ROOT_UPPER_PATH},workdir={ROOT_WORK_PATH}"),
    )
    .context("mount workspace root overlay")?;
    Ok(())
}

fn publish_workspace_oci_config(
    plan: &WorkspacePlan,
    workload_may_become_root: bool,
    has_cw_runtime: bool,
) -> Result<()> {
    let config = workspace_oci_config_with_cw(plan, has_cw_runtime, workload_may_become_root)?;
    runc_config::publish(Path::new(RUNC_CONFIG_PATH), &config)
}

/// The image's own `sudo` is on its root, so with Docker on the root allows
/// setuid; only root can make a root-owned setuid file there. The workspace,
/// home and `/tmp` stay `nosuid` either way (#5464).
fn root_overlay_flags(workload_may_become_root: bool) -> libc::c_ulong {
    if workload_may_become_root {
        libc::MS_NODEV
    } else {
        libc::MS_NOSUID | libc::MS_NODEV
    }
}

fn inherit_root_directory_metadata(lower: &Path, upper: &Path) -> Result<()> {
    let lower_metadata = fs::symlink_metadata(lower).context("inspect workspace lower root")?;
    let upper_metadata = fs::symlink_metadata(upper).context("inspect workspace upper root")?;
    ensure!(
        lower_metadata.file_type().is_dir() && upper_metadata.file_type().is_dir(),
        "workspace root overlay path is not a directory"
    );
    lchown(upper, lower_metadata.uid(), lower_metadata.gid())?;
    fs::set_permissions(
        upper,
        fs::Permissions::from_mode(lower_metadata.permissions().mode() & 0o7777),
    )
    .context("copy admitted OCI root mode to overlay upper")
}

fn ensure_exact_bytes(path: &Path, expected: &[u8], mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_file()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.permissions().mode() & 0o777 == mode
                    && metadata.nlink() == 1
                    && metadata.len() == expected.len() as u64,
                "root generation contains an invalid sealed file"
            );
            let actual = read_bounded(path, expected.len().saturating_add(1))?;
            ensure!(
                Sha256::digest(&actual) == Sha256::digest(expected),
                "root generation sealed file digest changed"
            );
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_durable(path, expected, mode).context("publish sealed root generation file")
        }
        Err(error) => Err(error).with_context(|| format!("inspect sealed file {}", path.display())),
    }
}

fn mount_cw_runtime_catalog(
    device: &Path,
    expected: Sha256Value,
    verify_payloads: bool,
) -> Result<CwRuntimeCatalog> {
    create_dir(Path::new(CW_RUNTIME_SOURCE), 0o555)?;
    let device = device.to_str().context("cw runtime device path")?;
    mount_fs(
        device,
        CW_RUNTIME_SOURCE,
        "ext4",
        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        "noload",
    )
    .context("mount independent readonly cw runtime disk")?;
    validate_cw_runtime_catalog(Some(expected), verify_payloads)?
        .context("cw runtime catalog is missing")
}

fn validate_cw_runtime_catalog(
    expected: Option<Sha256Value>,
    verify_payloads: bool,
) -> Result<Option<CwRuntimeCatalog>> {
    match fs::symlink_metadata(CW_RUNTIME_SOURCE) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect cw runtime catalog"),
        Ok(_) => {}
    }
    let directory = |path: &Path| -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.mode() & 0o7777 == 0o555,
            "cw runtime directory is not root-owned and sealed"
        );
        Ok(())
    };
    let read = |path: &Path, limit: usize, mode: u32| -> Result<Vec<u8>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.nlink() == 1
                && metadata.mode() & 0o7777 == mode
                && metadata.len() > 0
                && metadata.len() <= limit as u64,
            "invalid cw runtime file"
        );
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == metadata.len(),
            "cw runtime input changed size"
        );
        Ok(bytes)
    };
    let root = Path::new(CW_RUNTIME_SOURCE);
    directory(root)?;
    let source = CString::new(CW_RUNTIME_SOURCE)?;
    let mut status = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::statvfs(source.as_ptr(), status.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("inspect cw runtime mount");
    }
    let status = unsafe { status.assume_init() };
    let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
    ensure!(
        status.f_flag & required == required && status.f_flag & libc::ST_NOEXEC == 0,
        "cw runtime mount must be readonly, nosuid, nodev and executable"
    );
    let bytes = read(&root.join("catalog.json"), CW_RUNTIME_MAX_CATALOG, 0o444)?;
    if let Some(expected) = expected {
        ensure!(
            Sha256Value::from_bytes(Sha256::digest(&bytes).into()) == expected,
            "cw runtime catalog does not match the boot binding"
        );
    }
    let catalog = CwRuntimeCatalog::decode(&bytes).map_err(anyhow::Error::msg)?;
    ensure!(
        catalog.encode().map_err(anyhow::Error::msg)? == bytes,
        "noncanonical cw catalog"
    );
    let expected_names = std::iter::once("catalog.json".to_owned())
        .chain(
            catalog
                .runtimes
                .iter()
                .map(|runtime| runtime.payload.sha256.clone()),
        )
        .collect::<BTreeSet<_>>();
    let names = fs::read_dir(root)?
        .take(expected_names.len() + 1)
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
        })
        .collect::<io::Result<BTreeSet<_>>>()?;
    ensure!(names == expected_names, "unexpected cw catalog entry");
    for identity in &catalog.runtimes {
        let selected = root.join(&identity.payload.sha256);
        directory(&selected)?;
        let names = fs::read_dir(&selected)?
            .take(3)
            .map(|entry| {
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
            })
            .collect::<io::Result<BTreeSet<_>>>()?;
        ensure!(
            names == BTreeSet::from(["cw".to_owned(), "provenance.json".to_owned()]),
            "unexpected cw payload entry"
        );
        let provenance = read(
            &selected.join("provenance.json"),
            CW_RUNTIME_MAX_PROVENANCE,
            0o444,
        )?;
        ensure!(
            serde_json::from_slice::<crate::cw_runtime::CwRuntimeProvenance>(&provenance)?
                == *identity,
            "retained cw provenance changed"
        );
        if verify_payloads {
            let cw = read(&selected.join("cw"), CW_RUNTIME_MAX_BYTES, 0o555)?;
            identity.validate_payload(&cw).map_err(anyhow::Error::msg)?;
        } else {
            let cw_meta = fs::symlink_metadata(selected.join("cw"))?;
            ensure!(
                cw_meta.is_file()
                    && !cw_meta.file_type().is_symlink()
                    && cw_meta.uid() == 0
                    && cw_meta.gid() == 0
                    && cw_meta.nlink() == 1
                    && cw_meta.mode() & 0o7777 == 0o555
                    && cw_meta.len() == identity.payload.size
                    && cw_meta.len() <= CW_RUNTIME_MAX_BYTES as u64,
                "invalid cw runtime payload metadata"
            );
        }
    }
    Ok(Some(catalog))
}

fn bind_mount(source: &str, target: &str) -> Result<()> {
    mount_fs(source, target, "none", libc::MS_BIND, "")
        .with_context(|| format!("bind persistent guest path {source} at {target}"))?;
    mount_fs(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | STATE_MOUNT_FLAGS,
        "",
    )
    .with_context(|| format!("confine persistent guest bind mount {target}"))
}

/// [`bind_mount`] with every mount below `source`.
fn bind_mount_tree(source: &str, target: &str) -> Result<()> {
    mount_fs(source, target, "none", libc::MS_BIND | libc::MS_REC, "")
        .with_context(|| format!("bind persistent guest tree {source} at {target}"))?;
    mount_fs(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | STATE_MOUNT_FLAGS,
        "",
    )
    .with_context(|| format!("confine persistent guest bind mount {target}"))
}

fn bind_mount_confined(source: &str, target: &str, recursive: bool) -> Result<()> {
    let initial_flags = libc::MS_BIND | if recursive { libc::MS_REC } else { 0 };
    mount_fs(source, target, "none", initial_flags, "")
        .with_context(|| format!("bind private Docker path {target}"))?;
    mount_fs(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | STATE_MOUNT_FLAGS,
        "",
    )
    .with_context(|| format!("confine private Docker bind mount {target}"))
}

fn bind_mount_read_only(source: &str, target: &str) -> Result<()> {
    mount_fs(source, target, "none", libc::MS_BIND, "")
        .with_context(|| format!("bind sealed Docker path {target}"))?;
    mount_fs(
        source,
        target,
        "none",
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | STATE_MOUNT_FLAGS,
        "",
    )
    .with_context(|| format!("make sealed Docker path read-only {target}"))
}

fn create_dir(path: &Path, mode: u32) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect directory {}", path.display()))?;
    ensure!(
        metadata.file_type().is_dir(),
        "required path is not a directory"
    );
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set directory mode {}", path.display()))?;
    Ok(())
}

fn create_symlink(target: &str, link: &str) -> Result<()> {
    match std::os::unix::fs::symlink(target, link) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                fs::read_link(link).ok().as_deref() == Some(Path::new(target)),
                "existing guest device link has unexpected target"
            );
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("create guest device link {link}")),
    }
}

fn replace_ptmx_link() -> Result<()> {
    let path = Path::new("/dev/ptmx");
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_symlink() || metadata.file_type().is_char_device(),
                "existing /dev/ptmx has an unexpected file type"
            );
            if metadata.file_type().is_symlink()
                && fs::read_link(path).ok().as_deref() == Some(Path::new("/dev/pts/ptmx"))
            {
                return Ok(());
            }
            fs::remove_file(path).context("replace devtmpfs /dev/ptmx")?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect devtmpfs /dev/ptmx"),
    }
    std::os::unix::fs::symlink("/dev/pts/ptmx", path).context("link active devpts ptmx")
}

fn mount_fs(
    source: &str,
    target: &str,
    kind: &str,
    flags: libc::c_ulong,
    data: &str,
) -> Result<()> {
    let source = CString::new(source).context("mount source contains NUL")?;
    let target_c = CString::new(target).context("mount target contains NUL")?;
    let kind = CString::new(kind).context("mount type contains NUL")?;
    let data = CString::new(data).context("mount data contains NUL")?;
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("mount {kind:?} at {target}"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RuncReportedState {
    id: String,
    status: String,
    pid: i64,
}

struct WorkspaceStartGuard(Option<std::process::Child>);

impl WorkspaceStartGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn child(&mut self) -> &mut std::process::Child {
        self.0.as_mut().expect("workspace start child is present")
    }

    fn finish(mut self) -> std::process::Child {
        self.0.take().expect("workspace start child is present")
    }
}

impl Drop for WorkspaceStartGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = force_delete_workspace_container();
        }
    }
}

fn spawn_workspace_container(
    plan: &WorkspacePlan,
    projection_required: bool,
    allow_root: bool,
    mut daemon: Option<&mut std::process::Child>,
) -> Result<std::process::Child> {
    ensure!(
        !projection_required || daemon.is_some(),
        "bootstrap projection requires a local guest daemon"
    );
    prepare_runc_log()?;
    let runc_stderr = prepare_runc_stderr()?;
    setup_capture::prepare_guest_setup_log()?;
    record_boot_stage("runc-launching")?;
    let (mut readiness, readiness_writer) =
        UnixStream::pair().context("create trusted workspace readiness channel")?;
    readiness
        .set_nonblocking(true)
        .context("make workspace readiness channel nonblocking")?;
    let readiness_fd = readiness_writer.as_raw_fd();
    let carried = hosted_ingress::container_fds();
    hosted_ingress::verify_container_fd_plan(
        carried,
        hosted::active(),
        allow_root,
        hosted::confidential(),
        hosted::broker(),
    )?;
    let mut command = Command::new(RUNC_PATH);
    command
        .args([
            "--root",
            RUNC_STATE_PATH,
            "--log",
            RUNC_LOG_PATH,
            "--log-format",
            "json",
            "run",
            "--no-pivot",
            "--preserve-fds",
            hosted_ingress::preserved_fds(),
            "--bundle",
            RUNC_BUNDLE_PATH,
            WORKSPACE_CONTAINER_ID,
        ])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(runc_stderr));
    unsafe {
        command.pre_exec(move || {
            if readiness_fd != WORKSPACE_READY_FD
                && libc::dup2(readiness_fd, WORKSPACE_READY_FD) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(WORKSPACE_READY_FD, libc::F_SETFD, 0) == -1
                || !hosted_ingress::place_container_fds(carried)
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().context("start sealed runc workspace")?;
    let mut child = WorkspaceStartGuard::new(child);
    record_boot_stage("runc-running")?;
    drop(readiness_writer);
    let deadline = Instant::now() + WORKSPACE_START_TIMEOUT;
    if systemd_init::delegated_cgroup2_active(
        hosted::active(),
        hosted::confidential(),
        allow_root,
        systemd_init::active(),
    ) {
        systemd_init::serve_cgroup2_join(
            &mut readiness,
            child.child(),
            deadline,
            &POWEROFF_REQUESTED,
        )?;
    }
    let mut protocol = WorkspaceStartupProtocol::new(plan, sync_install_filesystem)?;
    let bootstrap = BootstrapParent::new(
        projection_required,
        daemon.as_deref().map(std::process::Child::id),
    );
    bootstrap.prelude(&mut readiness, deadline)?;
    protocol.bootstrap = Some(bootstrap);
    loop {
        if let Some(daemon) = daemon.as_deref_mut() {
            ensure!(
                daemon
                    .try_wait()
                    .context("observe bootstrap daemon")?
                    .is_none(),
                "daemon exited during workspace startup"
            );
        }
        if let Err(error) = ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED) {
            record_boot_stage("workspace-readiness-timeout")?;
            return Err(error);
        }
        validate_runc_log()?;
        validate_runc_stderr()?;
        let readiness_state = match protocol.advance(
            &mut readiness,
            plan,
            Path::new(INSTALL_STATE_PATH),
            deadline,
            &POWEROFF_REQUESTED,
        ) {
            Ok(state) => state,
            Err(error) => {
                record_boot_stage("workspace-readiness-invalid")?;
                return Err(error);
            }
        };
        match readiness_state {
            WorkspaceReadiness::Pending => {}
            WorkspaceReadiness::Ready if workspace_container_is_running()? => {
                ensure_workspace_start_active(deadline, &POWEROFF_REQUESTED)?;
                if let Some(bootstrap) = &protocol.bootstrap {
                    bootstrap.finish(deadline)?;
                }
                return Ok(child.finish());
            }
            WorkspaceReadiness::Ready => {}
            WorkspaceReadiness::Failed(stage) => {
                record_boot_stage(stage)?;
                if matches!(
                    stage,
                    "workspace-install-failed" | "workspace-startup-failed"
                ) {
                    setup_capture::wait_for_setup_log_served(Duration::from_secs(2));
                }
                bail!("sealed workspace init reported a bounded startup failure");
            }
        }
        if child
            .child()
            .try_wait()
            .context("observe sealed runc workspace startup")?
            .is_some()
        {
            sync_runc_stderr()?;
            record_boot_stage("workspace-container-exited")?;
            bail!("sealed runc workspace exited during startup");
        }
        if Instant::now() >= deadline {
            record_boot_stage("workspace-readiness-timeout")?;
            bail!("sealed runc workspace startup timed out");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

struct WorkspaceStartupProtocol {
    bootstrap: Option<BootstrapParent>,
    install: Vec<u8>,
    acknowledgement: Vec<u8>,
    ready: Vec<u8>,
    received: Vec<u8>,
    installed: bool,
    sync_filesystem: fn(&Path) -> Result<()>,
}

impl WorkspaceStartupProtocol {
    fn new(plan: &WorkspacePlan, sync_filesystem: fn(&Path) -> Result<()>) -> Result<Self> {
        Ok(Self {
            bootstrap: None,
            install: install_completion(plan)?,
            acknowledgement: workspace_install_acknowledgement(plan)?,
            ready: workspace_ready_message(plan)?,
            received: Vec::with_capacity(WORKSPACE_READY_LIMIT),
            installed: false,
            sync_filesystem,
        })
    }

    fn advance(
        &mut self,
        stream: &mut UnixStream,
        plan: &WorkspacePlan,
        marker: &Path,
        deadline: Instant,
        canceled: &AtomicBool,
    ) -> Result<WorkspaceReadiness> {
        ensure_workspace_start_active(deadline, canceled)?;
        if self.received.is_empty()
            && let Some(bootstrap) = &mut self.bootstrap
            && bootstrap.advance(stream, deadline)?
        {
            return Ok(WorkspaceReadiness::Pending);
        }
        let expected = if self.installed {
            &self.ready
        } else {
            &self.install
        };
        let state = advance_workspace_readiness(stream, expected, &mut self.received)?;
        if state == WorkspaceReadiness::Ready && !self.installed {
            complete_workspace_install(marker, plan, deadline, canceled, self.sync_filesystem)?;
            ensure_workspace_start_active(deadline, canceled)?;
            stream
                .write_all(&self.acknowledgement)
                .context("acknowledge durable workspace install completion")?;
            self.installed = true;
            self.received.clear();
            return Ok(WorkspaceReadiness::Pending);
        }
        Ok(state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkspaceReadiness {
    Pending,
    Ready,
    Failed(&'static str),
}

fn advance_workspace_readiness(
    stream: &mut UnixStream,
    expected: &[u8],
    received: &mut Vec<u8>,
) -> Result<WorkspaceReadiness> {
    let mut buffer = [0_u8; WORKSPACE_READY_LIMIT + 1];
    match stream.read(&mut buffer) {
        Ok(0) => {
            if received == expected {
                return Ok(WorkspaceReadiness::Ready);
            }
            if let Some(stage) = admitted_workspace_failure(received) {
                return Ok(WorkspaceReadiness::Failed(stage));
            }
            bail!("trusted workspace readiness channel closed early")
        }
        Ok(length) => {
            received.extend_from_slice(&buffer[..length]);
            ensure!(
                received.len() <= WORKSPACE_READY_LIMIT
                    && (expected.starts_with(received)
                        || WORKSPACE_FAILURE_FRAMES
                            .iter()
                            .any(|(frame, _)| frame.starts_with(received))),
                "trusted workspace readiness message is invalid"
            );
            // runc retains its preserved descriptor while the container is
            // alive, so EOF is not a protocol delimiter. Only trusted PID 1
            // can write: it marks this descriptor close-on-exec before any
            // image process is spawned. The fixed, digest-bound length is the
            // complete frame.
            if received == expected {
                Ok(WorkspaceReadiness::Ready)
            } else if let Some(stage) = admitted_workspace_failure(received) {
                Ok(WorkspaceReadiness::Failed(stage))
            } else {
                Ok(WorkspaceReadiness::Pending)
            }
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(WorkspaceReadiness::Pending),
        Err(error) => Err(error).context("read trusted workspace readiness"),
    }
}

fn admitted_workspace_failure(received: &[u8]) -> Option<&'static str> {
    WORKSPACE_FAILURE_FRAMES
        .iter()
        .find_map(|(frame, stage)| (*frame == received).then_some(*stage))
}

fn prepare_runc_log() -> Result<()> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let log = options
        .open(RUNC_LOG_PATH)
        .context("prepare bounded runc log")?;
    let metadata = log.metadata().context("inspect bounded runc log")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.nlink() == 1,
        "runc log is not an owner-private regular file"
    );
    log.sync_all().context("sync empty runc log")?;
    drop(log);
    validate_runc_log()
}

fn prepare_runc_stderr() -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let stderr = options
        .open(RUNC_STDERR_PATH)
        .context("prepare bounded runc stderr")?;
    validate_runc_stderr()?;
    stderr.sync_all().context("sync empty runc stderr")?;
    Ok(stderr)
}

fn validate_runc_stderr() -> Result<()> {
    let metadata = fs::symlink_metadata(RUNC_STDERR_PATH).context("inspect bounded runc stderr")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.gid() == unsafe { libc::getegid() }
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.nlink() == 1,
        "runc stderr is not an owner-private regular file"
    );
    ensure!(
        metadata.len() <= RUNC_LOG_LIMIT,
        "runc stderr exceeded its {} byte bound",
        RUNC_LOG_LIMIT
    );
    Ok(())
}

fn sync_runc_stderr() -> Result<()> {
    validate_runc_stderr()?;
    File::open(RUNC_STDERR_PATH)
        .context("open bounded runc stderr for sync")?
        .sync_all()
        .context("sync bounded runc stderr")
}

fn validate_runc_log() -> Result<()> {
    let metadata = fs::symlink_metadata(RUNC_LOG_PATH).context("inspect bounded runc log")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.nlink() == 1,
        "runc log is not an owner-private regular file"
    );
    ensure!(
        metadata.len() <= RUNC_LOG_LIMIT,
        "runc log exceeded its {} byte bound",
        RUNC_LOG_LIMIT
    );
    Ok(())
}

fn workspace_container_is_running() -> Result<bool> {
    validate_runc_log()?;
    let mut command = Command::new(RUNC_PATH);
    command
        .args(["--root", RUNC_STATE_PATH, "state", WORKSPACE_CONTAINER_ID])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("query sealed runc workspace state")?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("runc state stdout is unavailable"))?;
    let Some((status, bytes)) =
        wait_for_bounded_child_output(&mut child, &mut stdout, 64 * 1024, RUNC_CONTROL_TIMEOUT)
            .context("collect sealed runc workspace state")?
    else {
        bail!("sealed runc workspace state query timed out");
    };
    if !status.success() {
        return Ok(false);
    }
    let state: RuncReportedState =
        serde_json::from_slice(&bytes).context("decode sealed runc workspace state")?;
    ensure!(
        state.id == WORKSPACE_CONTAINER_ID && state.pid > 1,
        "sealed runc workspace reported an invalid identity"
    );
    Ok(state.status == "running")
}

fn wait_for_bounded_child_output(
    child: &mut std::process::Child,
    stdout: &mut std::process::ChildStdout,
    limit: usize,
    timeout: Duration,
) -> io::Result<Option<(std::process::ExitStatus, Vec<u8>)>> {
    let descriptor = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags == -1
        || unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
    {
        let error = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut status = None;
    let mut eof = false;
    loop {
        let mut buffer = [0_u8; 4096];
        loop {
            match stdout.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(length) => {
                    if bytes.len().saturating_add(length) > limit {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "child output exceeded its bound",
                        ));
                    }
                    bytes.extend_from_slice(&buffer[..length]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            }
        }
        if status.is_none() {
            status = match child.try_wait() {
                Ok(status) => status,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            };
        }
        if let Some(status) = status
            && eof
        {
            return Ok(Some((status, bytes)));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

struct DaemonStartGuard(Option<std::process::Child>);
impl Drop for DaemonStartGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            stop_daemon(child);
        }
    }
}

/// A generation's first boot: verify the setup pack, unpack the image onto
/// the root disk unless its lower is on an image disk, and derive and
/// persist the workspace plan. `persistent` are the disks the setup disk
/// may not alias.
fn plan_from_setup(binding: SetupBinding, persistent: &[&Path]) -> Result<WorkspacePlan> {
    let setup_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        SETUP_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    ensure!(
        persistent
            .iter()
            .all(|disk| *disk != setup_device.as_path()),
        "setup disk must be distinct from every persistent disk"
    );
    validate_block_device(&setup_device)?;
    let mut setup = open_setup_device(&setup_device)?;
    let header = verify_setup_header(&mut setup, binding)?;
    image_attach::bind_first_boot(&header)?;
    record_boot_stage("setup-header-ready")?;
    let contents = match verify_setup_contents(&mut setup, &header) {
        Ok(contents) => contents,
        Err(error) => {
            record_boot_stage(setup_content_failure_stage(&error))?;
            return Err(error).context("verify every guest setup object and layer digest");
        }
    };
    record_boot_stage("setup-content-ready")?;
    // An attached VM's lower is already on the image disk.
    if !image_attach::attached()
        && let Err(error) =
            apply_setup_layers(&mut setup, &header, &contents, Path::new(ROOT_MOUNT_PATH))
    {
        record_boot_stage(setup_apply_failure_stage(&error))?;
        return Err(error).context("apply every admitted OCI layer into the staging root");
    }
    record_boot_stage("root-layers-ready")?;
    let config_bytes = match header.image {
        crate::SetupImage::AttachFromDisk { .. } => {
            hosted_oci::read_disk_oci_config(Path::new(crate::image_disk::IMAGE_DISK_MOUNT))?
        }
        _ => contents.config.clone(),
    };
    if hosted::active() {
        let labels = hosted_oci::extract_oci_labels(&config_bytes);
        systemd_init::configure_hosted_workspace_init(
            Path::new(root_lower_path()),
            labels.as_ref(),
        );
    }
    let plan = if hosted::active() {
        WorkspacePlan::from_verified_setup_hosted(
            &contents.project,
            &config_bytes,
            &header,
            Path::new(root_lower_path()),
        )
    } else {
        WorkspacePlan::from_verified_setup(
            &contents.project,
            &config_bytes,
            &header,
            Path::new(root_lower_path()),
        )
    }
    .context("derive sealed workspace execution plan")?;
    let plan = systemd_init::finalize_setup_plan_for_boot(
        hosted::active(),
        Path::new(root_lower_path()),
        plan,
    )?;
    persist_workspace_plan(&plan)?;
    Ok(plan)
}

fn spawn_daemon() -> Result<std::process::Child> {
    let mut command = Command::new(INIT_PATH);
    command
        .arg("daemon")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    command
        .spawn()
        .context("spawn environment-free guest daemon")
}

fn wait_for_docker_ready(child: &mut std::process::Child, gid: u32) -> Result<()> {
    let deadline = Instant::now() + DOCKER_START_TIMEOUT;
    let ready_marker = Path::new(docker_daemon::DOCKER_READY_PATH);
    loop {
        if let Some(status) = child.try_wait().context("observe Docker startup")? {
            bail!("guest-local Docker daemon exited during startup: {status}");
        }
        if ready_marker.symlink_metadata().is_ok() {
            let metadata = fs::symlink_metadata(DOCKER_SOCKET_PATH)
                .context("inspect admitted guest-local Docker socket")?;
            ensure!(
                metadata.file_type().is_socket()
                    && metadata.uid() == 0
                    && metadata.gid() == gid
                    && metadata.permissions().mode() & 0o777 == 0o660,
                "guest-local Docker socket admission failed"
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("guest-local Docker daemon readiness timed out");
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn supervise_guest(
    mut daemon: Option<std::process::Child>,
    mut workspace: std::process::Child,
    mut network: std::process::Child,
    mut docker: Option<std::process::Child>,
    poweroff: UnixDatagram,
    mut vm_only: Option<vm_only::Keeper>,
) -> Result<()> {
    loop {
        validate_runc_log()?;
        if let Some(vm_only) = vm_only.as_mut() {
            vm_only.tick();
        }
        if POWEROFF_REQUESTED.load(Ordering::Acquire) || container_poweroff_requested(&poweroff)? {
            // The workload, sessions included, gets SIGTERM and its grace
            // before the daemon stops: a session's processes end with it.
            // Guest-local dockerd stops concurrently across both phases so
            // daemon, network, and runc teardown do not wait behind it.
            thread::scope(|scope| {
                let docker_stop = docker
                    .as_mut()
                    .map(|docker| scope.spawn(move || stop_docker_daemon(docker)));
                terminate_workspace_workload(&mut workspace);
                let daemon_stop = daemon
                    .as_mut()
                    .map(|daemon| scope.spawn(move || stop_daemon(daemon)));
                let network_stop = scope.spawn(|| stop_network_agent(&mut network));
                kill_workspace_container(&mut workspace);
                if let Some(handle) = daemon_stop {
                    let _ = handle.join();
                }
                let _ = network_stop.join();
                if let Some(handle) = docker_stop {
                    let _ = handle.join();
                }
            });
            return power_off();
        }
        if let Some(daemon) = daemon.as_mut()
            && daemon.try_wait().context("observe guest daemon")?.is_some()
        {
            eprintln!("guest daemon exited; powering off generation");
            stop_workspace_container(&mut workspace);
            if let Some(docker) = docker.as_mut() {
                stop_docker_daemon(docker);
            }
            stop_network_agent(&mut network);
            return power_off();
        }
        if workspace
            .try_wait()
            .context("observe sealed runc workspace")?
            .is_some()
        {
            eprintln!("workspace container exited; powering off generation");
            if let Some(daemon) = daemon.as_mut() {
                stop_daemon(daemon);
            }
            if let Some(docker) = docker.as_mut() {
                stop_docker_daemon(docker);
            }
            stop_network_agent(&mut network);
            let _ = force_delete_workspace_container();
            return power_off();
        }
        if network
            .try_wait()
            .context("observe trusted guest network agent")?
            .is_some()
        {
            eprintln!("guest network agent exited; powering off generation");
            if let Some(daemon) = daemon.as_mut() {
                stop_daemon(daemon);
            }
            stop_workspace_container(&mut workspace);
            if let Some(docker) = docker.as_mut() {
                stop_docker_daemon(docker);
            }
            return power_off();
        }
        if let Some(docker) = docker.as_mut()
            && docker
                .try_wait()
                .context("observe guest-local Docker daemon")?
                .is_some()
        {
            eprintln!("guest-local Docker daemon exited; powering off generation");
            if let Some(daemon) = daemon.as_mut() {
                stop_daemon(daemon);
            }
            stop_workspace_container(&mut workspace);
            stop_network_agent(&mut network);
            return power_off();
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn stop_docker_daemon(docker: &mut std::process::Child) {
    if docker.try_wait().ok().flatten().is_some() {
        return;
    }
    if let Ok(pid) = libc::pid_t::try_from(docker.id()) {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + DAEMON_SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if docker.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = docker.kill();
    let _ = docker.wait();
}

fn stop_network_agent(network: &mut std::process::Child) {
    if network.try_wait().ok().flatten().is_some() {
        return;
    }
    if let Ok(pid) = libc::pid_t::try_from(network.id()) {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + DAEMON_SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if network.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = network.kill();
    let _ = network.wait();
}

fn container_poweroff_requested(socket: &UnixDatagram) -> Result<bool> {
    let mut message = [0_u8; 16];
    for _ in 0..CONTROL_MESSAGE_LIMIT {
        match socket.recv(&mut message) {
            Ok(length) if &message[..length] == b"poweroff" => return Ok(true),
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error).context("receive workspace poweroff request"),
        }
    }
    Ok(false)
}

fn stop_daemon(daemon: &mut std::process::Child) {
    if daemon.try_wait().ok().flatten().is_some() {
        return;
    }
    if let Ok(pid) = libc::pid_t::try_from(daemon.id()) {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + DAEMON_SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if daemon.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
}

/// SIGTERM the running workspace's processes and wait up to their grace
/// (#2760); nothing when the container already exited.
fn terminate_workspace_workload(workspace: &mut std::process::Child) {
    if workspace.try_wait().ok().flatten().is_none()
        && let Some(init) = shutdown::container_init_pid()
    {
        if systemd_init::active() {
            shutdown::terminate_systemd_workspace(workspace, init, shutdown::SYSTEMD_STOP_GRACE);
        } else {
            shutdown::terminate_workload(init, shutdown::WORKLOAD_STOP_GRACE);
        }
    }
}

fn stop_workspace_container(workspace: &mut std::process::Child) {
    // The workload gets SIGTERM and a bounded grace before the container is
    // killed (#2760).
    terminate_workspace_workload(workspace);
    kill_workspace_container(workspace);
}

/// Kill the workspace container and wait for it, with no grace: the caller
/// already gave one, or the container must stop now.
fn kill_workspace_container(workspace: &mut std::process::Child) {
    if workspace.try_wait().ok().flatten().is_some() {
        let _ = force_delete_workspace_container();
        return;
    }
    let kill_completed = run_runc_control(&[
        "--root",
        RUNC_STATE_PATH,
        "kill",
        WORKSPACE_CONTAINER_ID,
        "KILL",
    ])
    .ok()
    .flatten()
    .is_some();
    let deadline = if kill_completed {
        Instant::now() + WORKSPACE_STOP_TIMEOUT
    } else {
        Instant::now()
    };
    while Instant::now() < deadline {
        if workspace.try_wait().ok().flatten().is_some() {
            let _ = force_delete_workspace_container();
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = workspace.kill();
    let _ = workspace.wait();
    let _ = force_delete_workspace_container();
}

fn force_delete_workspace_container() -> io::Result<()> {
    let _ = run_runc_control(&[
        "--root",
        RUNC_STATE_PATH,
        "delete",
        "--force",
        WORKSPACE_CONTAINER_ID,
    ])?;
    Ok(())
}

fn run_runc_control(arguments: &[&str]) -> io::Result<Option<std::process::ExitStatus>> {
    let mut child = Command::new(RUNC_PATH)
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + RUNC_CONTROL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

extern "C" fn request_poweroff_signal(_: libc::c_int) {
    POWEROFF_REQUESTED.store(true, Ordering::Release);
}

fn install_poweroff_handlers() -> Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = request_poweroff_signal as *const () as usize;
    action.sa_flags = libc::SA_NOCLDSTOP;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    for signal in [libc::SIGUSR1, libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
            return Err(io::Error::last_os_error()).context("install guest init signal handler");
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        return;
    };
    let Ok(mut interrupt) = signal(SignalKind::interrupt()) else {
        return;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

fn power_off() -> Result<()> {
    // Every guest-written disk is unmounted, or remounted read-only, so its
    // journal is checkpointed and marked clean at the next mount and host
    // e2fsck (#2760). Avoid a redundant full `sync()` beforehand because each
    // unmount already flushes its own filesystem.
    let released = shutdown::release_filesystems();
    if !released.failed.is_empty() {
        eprintln!(
            "guest poweroff: {} unmounted, {} read-only, still writable: {:?}",
            released.unmounted, released.read_only, released.failed
        );
    }
    unsafe {
        libc::sync();
    }
    let result = unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) };
    if result == -1 {
        return Err(io::Error::last_os_error()).context("power off guest");
    }
    bail!("guest poweroff syscall unexpectedly returned")
}

/// PID 1 must not return into the kernel after a setup or supervision error.
/// Attempt a synchronized poweroff and, if the syscall itself fails, attempt
/// to kill the remaining workload and keep polling for exited children until
/// the host force-stops the failed VM.
pub fn halt_after_init_failure() -> ! {
    unsafe {
        libc::sync();
        if libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) == -1 {
            // The VM should grant PID 1 CAP_SYS_BOOT. If it does not, make a
            // best-effort attempt to stop every other guest process while the
            // host times out and force-stops the failed VM.
            libc::kill(-1, libc::SIGKILL);
        }
    }
    eprintln!("guest PID 1 poweroff failed; halting without exiting");
    loop {
        unsafe {
            let mut status = 0;
            while libc::waitpid(-1, &mut status, libc::WNOHANG) > 0 {}
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn validate_nonce(nonce: &OsStr) -> Result<&str> {
    let nonce = nonce
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("nonce is not UTF-8"))?;
    ensure!(
        !nonce.is_empty() && nonce.len() <= NONCE_MAX_LEN,
        "nonce length is invalid"
    );
    ensure!(
        nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "nonce contains invalid characters"
    );
    Ok(nonce)
}

fn read_nonce(path: &Path) -> Result<String> {
    ensure!(path.is_absolute(), "nonce path must be absolute");
    let bytes = read_bounded(path, NONCE_MAX_LEN + 1).context("read guest nonce")?;
    let nonce = OsStr::from_bytes(&bytes);
    Ok(validate_nonce(nonce)?.to_owned())
}

/// Clear both agents' Codewire logins unless this state disk last booted as
/// `environment_id` (docs/dev/SECRETS-AND-CREDENTIALS.md, "Direct delivery
/// exceptions"). A failure is logged and never stops the daemon; it is retried
/// at the next boot.
fn clear_logins_on_environment_change(
    marker: &Path,
    environment_id: uuid::Uuid,
    codex: &codewire_daemon::codex_home::CodexHome,
    claude: &codewire_daemon::claude_home::ClaudeHome,
    antigravity: &codewire_daemon::antigravity_home::AntigravityHome,
) {
    if let Err(error) = sync_login_environment(marker, environment_id, || {
        codewire_daemon::login_cleanup::clear_logins(codex, claude).and(
            codewire_daemon::login_cleanup::clear_antigravity_login(antigravity),
        )
    }) {
        eprintln!(
            "codewire guest: delivered logins were not cleared for this environment: {error:#}"
        );
    }
}

/// Run `clear` unless `marker` records `environment_id`, then record it. An
/// absent, unreadable or other marker means the disk last booted as another
/// environment, or before the marker existed. The marker is written only after
/// `clear` succeeded. Returns whether `clear` ran.
fn sync_login_environment(
    marker: &Path,
    environment_id: uuid::Uuid,
    clear: impl FnOnce() -> io::Result<()>,
) -> Result<bool> {
    let expected = environment_id.hyphenated().to_string();
    let recorded = match fs::symlink_metadata(marker) {
        Ok(metadata) if metadata.file_type().is_file() => fs::read_to_string(marker).ok(),
        _ => None,
    };
    if recorded.as_deref() == Some(expected.as_str()) {
        return Ok(false);
    }
    clear().context("clear delivered agent logins")?;
    write_durable(marker, expected.as_bytes(), 0o600).context("record the login environment")?;
    Ok(true)
}

fn write_durable(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    ensure!(path.is_absolute(), "durable output path must be absolute");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("durable output has no parent"))?;
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| anyhow::anyhow!("durable output name is invalid"))?;

    for _ in 0..16 {
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), sequence));
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary);
        let mut file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create durable temporary file"),
        };
        let operation = (|| {
            // The process umask narrows the creation mode; the published
            // mode is exact.
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            File::open(parent)?.sync_all()?;
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = operation {
            let _ = fs::remove_file(&temporary);
            return Err(error).context("commit durable guest file");
        }
        return Ok(());
    }
    bail!("durable temporary filename collisions exceeded limit")
}

fn ensure_init_is_expected(container: bool) -> Result<()> {
    let (process, expected) = if container {
        ("self", Path::new(CONTAINER_INIT_PATH))
    } else {
        ("1", Path::new(INIT_PATH))
    };
    let executable = fs::read_link(format!("/proc/{process}/exe"))
        .context("inspect sealed guest init executable")?;
    ensure!(
        executable == expected,
        "guest helper is not the sealed Codewire init"
    );
    Ok(())
}

trait PoweroffOperations {
    fn persist_marker(&mut self) -> Result<()>;
    fn emit_marker(&mut self) -> Result<()>;
    fn signal_init(&mut self) -> Result<()>;
}

fn request_poweroff(operations: &mut impl PoweroffOperations) -> Result<()> {
    operations.persist_marker()?;
    operations.emit_marker()?;
    operations.signal_init()
}

struct RealPoweroffOperations {
    marker: String,
    marker_path: PathBuf,
    target: PoweroffTarget,
}

enum PoweroffTarget {
    SignalGuestInit,
    Socket(PathBuf),
}

impl PoweroffOperations for RealPoweroffOperations {
    fn persist_marker(&mut self) -> Result<()> {
        write_durable(&self.marker_path, self.marker.as_bytes(), 0o600)
    }

    fn emit_marker(&mut self) -> Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(self.marker.as_bytes())?;
        stdout.flush()?;
        Ok(())
    }

    fn signal_init(&mut self) -> Result<()> {
        match &self.target {
            PoweroffTarget::SignalGuestInit => {
                if unsafe { libc::kill(1, libc::SIGUSR1) } == -1 {
                    return Err(io::Error::last_os_error())
                        .context("signal guest init for poweroff");
                }
            }
            PoweroffTarget::Socket(path) => {
                let socket = UnixDatagram::unbound().context("open workspace poweroff socket")?;
                socket
                    .send_to(b"poweroff", path)
                    .context("request workspace VM poweroff")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_plan::PLAN_SCHEMA_VERSION;
    use std::sync::Arc;
    use std::task::{Wake, Waker};
    use tempfile::TempDir;

    // The startup deadline these tests pass is not what they test; a busy CI
    // guest (thousands of tests at once from one archive) took 3.4 s for one
    // that had 1 s (codewire run 21606). Tests of the deadline itself keep theirs.
    const TEST_STARTUP_DEADLINE: Duration = Duration::from_secs(30);

    #[derive(Default)]
    struct CountingWake(AtomicU64);

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn delivered_logins_are_cleared_once_per_environment() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("login-environment");
        let source = uuid::Uuid::from_u128(1);
        let fork = uuid::Uuid::from_u128(2);
        let clears = std::cell::Cell::new(0);
        let clear = || {
            clears.set(clears.get() + 1);
            Ok(())
        };

        // A disk from before the marker existed, then the same environment again.
        assert!(sync_login_environment(&marker, source, clear).unwrap());
        assert!(!sync_login_environment(&marker, source, clear).unwrap());
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            source.hyphenated().to_string()
        );
        // The same disk booted as another environment, such as a fork.
        assert!(sync_login_environment(&marker, fork, clear).unwrap());
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            fork.hyphenated().to_string()
        );
        assert_eq!(clears.get(), 2);
    }

    #[test]
    fn a_failed_clear_is_retried_and_an_odd_marker_is_not_trusted() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("login-environment");
        let environment = uuid::Uuid::from_u128(3);

        let failed = sync_login_environment(&marker, environment, || {
            Err(io::Error::other("clear failed"))
        });
        assert!(failed.is_err());
        assert!(
            !marker.exists(),
            "the marker is recorded only after a clear"
        );
        assert!(sync_login_environment(&marker, environment, || Ok(())).unwrap());

        // A marker that is a symlink to the right text is not trusted.
        let elsewhere = temporary.path().join("elsewhere");
        fs::write(&elsewhere, environment.hyphenated().to_string()).unwrap();
        fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &marker).unwrap();
        assert!(sync_login_environment(&marker, environment, || Ok(())).unwrap());
        assert!(fs::symlink_metadata(&marker).unwrap().file_type().is_file());
    }

    pub(super) fn test_workspace_plan() -> WorkspacePlan {
        WorkspacePlan {
            schema_version: PLAN_SCHEMA_VERSION,
            root_generation: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_owned(),
            project_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_owned(),
            installation_plan_sha256: None,
            identity: WorkspaceIdentity {
                username: "root".to_owned(),
                home: "/root".to_owned(),
                shell: "/bin/sh".to_owned(),
                uid: 0,
                gid: 0,
                additional_gids: Vec::new(),
            },
            environment: vec![
                format!("CODEX_HOME={}", crate::CODEX_GUEST_HOME_PATH),
                "HOME=/root".to_owned(),
                "LANG=C.UTF-8".to_owned(),
                "LOGNAME=root".to_owned(),
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
                "SHELL=/bin/sh".to_owned(),
                "USER=root".to_owned(),
            ],
            explicit_environment_keys: Vec::new(),
            workload_args: Vec::new(),
            workload_cwd: "/workspace".to_owned(),
            session_cwd: "/workspace".to_owned(),
            install_command: String::new(),
            startup_script: String::new(),
            skills_selected: false,
            ssh_known_hosts: Vec::new(),
        }
    }

    #[test]
    fn disk_discovery_requires_one_exact_whole_disk_serial() {
        let temporary = TempDir::new().unwrap();
        let sys = temporary.path().join("sys");
        let dev = temporary.path().join("dev");
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&dev).unwrap();
        for (name, serial) in [
            ("vda", "CWSTATE1\n"),
            ("vda1", "CWSTATE1\n"),
            ("vdb", "other\n"),
        ] {
            fs::create_dir(sys.join(name)).unwrap();
            fs::write(sys.join(name).join("serial"), serial).unwrap();
        }

        assert_eq!(
            find_disk_by_serial(&sys, &dev, STATE_DISK_SERIAL).unwrap(),
            dev.join("vda")
        );
        fs::write(sys.join("vdb").join("serial"), "CWSTATE1\n").unwrap();
        assert!(
            find_disk_by_serial(&sys, &dev, STATE_DISK_SERIAL)
                .unwrap_err()
                .to_string()
                .contains("multiple")
        );
    }

    #[test]
    fn nonce_write_is_atomic_and_strict() {
        let temporary = TempDir::new().unwrap();
        let output = temporary.path().join("nonce");

        write_durable(&output, b"nonce_123", 0o600).unwrap();
        assert_eq!(read_nonce(&output).unwrap(), "nonce_123");
        write_durable(&output, b"replacement-456", 0o600).unwrap();
        assert_eq!(read_nonce(&output).unwrap(), "replacement-456");
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(validate_nonce(OsStr::new("contains space")).is_err());
        assert!(!fs::read_dir(temporary.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp.")
        }));
    }

    #[test]
    fn an_openai_only_vm_projects_the_api_key_codex_route_and_switches_back() {
        let temporary = TempDir::new().unwrap();
        let codex_home = temporary.path().join("codex");
        fs::create_dir(&codex_home).unwrap();
        fs::set_permissions(&codex_home, fs::Permissions::from_mode(0o700)).unwrap();
        let mut plan = test_workspace_plan();
        plan.identity.uid = unsafe { libc::geteuid() };
        plan.identity.gid = unsafe { libc::getegid() };
        let config = codex_home.join(codewire_access::CODEX_CONFIG_FILE_NAME);
        let openai =
            codewire_access::ManagedCredentialClients::from_profile_slots(["openai"]).unwrap();
        // The bytes a hosted managed Codex agent's private home gets for the
        // OpenAI API-key route.
        let api = codewire_access::CodexProviderProjection::for_openai_api_loopback_port(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT,
        )
        .unwrap()
        .into_config_toml();
        prepare_codex_projection_at(&codex_home, &plan, openai, None).unwrap();
        assert_eq!(fs::read(&config).unwrap(), api.as_bytes());
        assert!(!codex_home.join("auth.json").exists());

        // Intercepted, both OpenAI-only and Codex retire the loopback managed
        // provider and write only the sandbox setting (#4002).
        let intercepted = codewire_access::Interception::new(None);
        prepare_codex_projection_at(&codex_home, &plan, openai, Some(&intercepted)).unwrap();
        assert_eq!(
            fs::read_to_string(&config).unwrap(),
            "sandbox_mode = \"danger-full-access\"\n"
        );

        // Selecting a Codex slot later switches the home to the Codex route.
        let codex =
            codewire_access::ManagedCredentialClients::from_profile_slots(["codex", "openai"])
                .unwrap();
        prepare_codex_projection_at(&codex_home, &plan, codex, Some(&intercepted)).unwrap();
        assert_eq!(
            fs::read_to_string(&config).unwrap(),
            "sandbox_mode = \"danger-full-access\"\n"
        );
        prepare_codex_projection_at(&codex_home, &plan, codex, None).unwrap();
        assert_eq!(
            fs::read(&config).unwrap(),
            codewire_access::CodexProviderProjection::for_loopback_port(
                codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT,
            )
            .unwrap()
            .into_config_toml()
            .as_bytes()
        );
        prepare_codex_projection_at(&codex_home, &plan, Default::default(), None).unwrap();
        assert!(!config.exists());
    }

    #[test]
    fn codex_projection_converges_without_following_guest_config_symlinks() {
        let temporary = TempDir::new().unwrap();
        let codex_home = temporary.path().join("codex");
        fs::create_dir(&codex_home).unwrap();
        fs::set_permissions(&codex_home, fs::Permissions::from_mode(0o700)).unwrap();
        let mut plan = test_workspace_plan();
        plan.identity.uid = unsafe { libc::geteuid() };
        plan.identity.gid = unsafe { libc::getegid() };
        let config = codex_home.join(codewire_access::CODEX_CONFIG_FILE_NAME);
        let clients =
            codewire_access::ManagedCredentialClients::from_profile_slots(["codex"]).unwrap();
        let expected = codewire_access::CodexProviderProjection::for_loopback_port(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT,
        )
        .unwrap()
        .into_config_toml();

        prepare_codex_projection_at(&codex_home, &plan, clients, None).unwrap();
        assert_eq!(fs::read(&config).unwrap(), expected.as_bytes());
        let metadata = fs::symlink_metadata(&config).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), plan.identity.uid);
        assert_eq!(metadata.gid(), plan.identity.gid);
        assert_eq!(metadata.nlink(), 1);
        assert!(!codex_home.join("auth.json").exists());

        let outside = temporary.path().join("outside");
        fs::write(&outside, b"outside-sentinel").unwrap();
        fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&outside, &config).unwrap();
        prepare_codex_projection_at(&codex_home, &plan, clients, None).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"outside-sentinel");
        assert_eq!(fs::read(&config).unwrap(), expected.as_bytes());
        assert!(fs::symlink_metadata(&config).unwrap().file_type().is_file());

        prepare_codex_projection_at(&codex_home, &plan, clients, None).unwrap();
        assert_eq!(fs::read(&config).unwrap(), expected.as_bytes());

        let other_state = codex_home.join("history.jsonl");
        fs::write(&other_state, b"preserve-workload-history").unwrap();
        prepare_codex_projection_at(&codex_home, &plan, Default::default(), None).unwrap();
        assert!(!config.exists());
        assert_eq!(
            fs::read(&other_state).unwrap(),
            b"preserve-workload-history"
        );
        prepare_codex_projection_at(&codex_home, &plan, Default::default(), None).unwrap();
        std::os::unix::fs::symlink(&outside, &config).unwrap();
        prepare_codex_projection_at(&codex_home, &plan, Default::default(), None).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"outside-sentinel");
        assert!(fs::symlink_metadata(&config).is_err());
        prepare_codex_projection_at(&codex_home, &plan, clients, None).unwrap();
        fs::remove_file(&config).unwrap();
        fs::create_dir(&config).unwrap();
        assert!(prepare_codex_projection_at(&codex_home, &plan, clients, None).is_err());
        assert!(fs::symlink_metadata(&config).unwrap().file_type().is_dir());
    }

    #[test]
    fn gh_projection_is_one_private_file_naming_the_workspace_ingress_socket() {
        let temporary = TempDir::new().unwrap();
        let root = temporary.path().join("gh");
        let mut identity = test_workspace_plan().identity;
        identity.uid = unsafe { libc::geteuid() };
        identity.gid = unsafe { libc::getegid() };
        let config = root.join(codewire_access::GH_CONFIG_FILE_NAME);
        let github =
            codewire_access::ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let other = codewire_access::ManagedCredentialClients::from_profile_slots(["codex", "ssh"])
            .unwrap();

        // Not selected: nothing is created.
        prepare_gh_projection_at(&root, &identity, other, None).unwrap();
        assert!(fs::symlink_metadata(&root).is_err());

        prepare_gh_projection_at(&root, &identity, github, None).unwrap();
        // The socket the workspace sees, beside the directory it is given.
        assert_eq!(
            fs::read_to_string(&config).unwrap(),
            "version: 1\nhttp_unix_socket: /run/codewire-host/credential.sock\n"
        );
        assert_eq!(
            CONTAINER_CREDENTIAL_SOCKET,
            "/run/codewire-host/credential.sock"
        );
        let directory = fs::symlink_metadata(&root).unwrap();
        assert!(directory.file_type().is_dir());
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);
        assert_eq!(directory.uid(), identity.uid);
        let metadata = fs::symlink_metadata(&config).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (identity.uid, identity.gid)
        );
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

        // The guest path and the workspace path are the same directory on
        // the control mount, and the workspace's variable names the latter.
        assert_eq!(
            Path::new(CONTAINER_GH_CONFIG_PATH).strip_prefix(CONTAINER_CONTROL_PATH),
            Path::new(codewire_access::GH_NATIVE_CONFIG_DIR)
                .strip_prefix(CONTAINER_CONTROL_DESTINATION)
        );
        assert_eq!(
            Path::new(CREDENTIAL_INGRESS_SOCKET).strip_prefix(CONTAINER_CONTROL_PATH),
            Path::new(CONTAINER_CREDENTIAL_SOCKET).strip_prefix(CONTAINER_CONTROL_DESTINATION)
        );

        // A symlink of the file's name is replaced, never followed.
        let outside = temporary.path().join("outside");
        fs::write(&outside, b"outside-sentinel").unwrap();
        fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&outside, &config).unwrap();
        prepare_gh_projection_at(&root, &identity, github, None).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"outside-sentinel");
        assert!(fs::symlink_metadata(&config).unwrap().file_type().is_file());

        // Deselected: Codewire's file and empty directory go.
        prepare_gh_projection_at(&root, &identity, other, None).unwrap();
        assert!(fs::symlink_metadata(&root).is_err());
        // Anything else left in the directory stays.
        prepare_gh_projection_at(&root, &identity, github, None).unwrap();
        fs::write(root.join("state.yml"), b"preserve").unwrap();
        prepare_gh_projection_at(&root, &identity, Default::default(), None).unwrap();
        assert!(!config.exists());
        assert_eq!(fs::read(root.join("state.yml")).unwrap(), b"preserve");
    }

    #[test]
    fn network_check_requires_exactly_loopback_and_the_pinned_tun() {
        let temporary = TempDir::new().unwrap();
        let net_dev = temporary.path().join("dev");
        fs::write(
            &net_dev,
            "Inter-| Receive | Transmit\n\
             face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n\
             lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n\
             cw0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        )
        .unwrap();
        let route = temporary.path().join("route");
        fs::write(
            &route,
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             cw0 00000000 010200C0 0003 0 0 0 00000000 0 0 0\n\
             cw0 000200C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n",
        )
        .unwrap();
        let ipv6_route = temporary.path().join("ipv6_route");
        fs::write(
            &ipv6_route,
            "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000 00000001 00000000 80200001 lo\n",
        )
        .unwrap();
        let gateway = NETWORK_GATEWAY_ADDRESS.parse().unwrap();
        verify_isolated_tun(NETWORK_INTERFACE, gateway, &net_dev, &route, &ipv6_route).unwrap();
        // A default route via any other gateway is refused: a broker-mode
        // guest's 192.0.2.5 passes only when that is the boot's gateway.
        let broker: std::net::Ipv4Addr =
            hosted::eth0_addresses_for(crate::hosted_control::HOSTED_BROKER_PARAMETER)
                .1
                .parse()
                .unwrap();
        assert!(
            verify_isolated_tun(NETWORK_INTERFACE, broker, &net_dev, &route, &ipv6_route).is_err()
        );
        let broker_route = temporary.path().join("broker-route");
        fs::write(
            &broker_route,
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             cw0 00000000 050200C0 0003 0 0 0 00000000 0 0 0\n\
             cw0 040200C0 00000000 0001 0 0 0 FCFFFFFF 0 0 0\n",
        )
        .unwrap();
        verify_isolated_tun(
            NETWORK_INTERFACE,
            broker,
            &net_dev,
            &broker_route,
            &ipv6_route,
        )
        .unwrap();
        assert!(
            verify_isolated_tun(
                NETWORK_INTERFACE,
                gateway,
                &net_dev,
                &broker_route,
                &ipv6_route
            )
            .is_err()
        );

        OpenOptions::new()
            .append(true)
            .open(&net_dev)
            .unwrap()
            .write_all(b"eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
            .unwrap();
        assert!(
            verify_isolated_tun(NETWORK_INTERFACE, gateway, &net_dev, &route, &ipv6_route).is_err()
        );
    }

    #[test]
    fn runc_helper_accepts_only_the_sealed_pty_shell_environment() {
        assert!(runc_helper_environment_is_admitted(&[]));
        assert!(runc_helper_environment_is_admitted(&[(
            OsString::from("SHELL"),
            OsString::from(INIT_PATH),
        )]));
        for rejected in [
            vec![(OsString::from("SHELL"), OsString::from("/bin/sh"))],
            vec![(OsString::from("PATH"), OsString::from("/bin"))],
            vec![
                (OsString::from("SHELL"), OsString::from(INIT_PATH)),
                (OsString::from("TOKEN"), OsString::from("secret")),
            ],
        ] {
            assert!(!runc_helper_environment_is_admitted(&rejected));
        }
    }

    #[test]
    fn workspace_hostname_file_matches_runtime_hostname() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("hostname");
        publish_container_hostname(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"codewire\n");
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o444);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn workspace_hosts_contains_only_runtime_owned_local_names() {
        let temporary = TempDir::new().unwrap();
        let path = temporary.path().join("hosts");
        publish_container_hosts(&path).unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            b"127.0.0.1 localhost\n192.0.2.2 codewire\n"
        );
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o444);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn workspace_hostname_has_a_runtime_owned_read_only_hosts_mapping() {
        let plan = test_workspace_plan();
        let config: serde_json::Value =
            serde_json::from_slice(&workspace_oci_config(&plan).unwrap()).unwrap();
        assert_eq!(config["hostname"], "codewire");
        let hosts = config["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["destination"] == "/etc/hosts")
            .expect("the runtime hostname must resolve without upstream DNS");
        assert_eq!(hosts["source"], "/run/codewire/container/hosts");
        assert_eq!(hosts["type"], "none");
        assert_eq!(
            hosts["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
    }

    #[test]
    fn workspace_container_runs_in_the_freezable_workload_cgroup() {
        let plan = test_workspace_plan();
        let config: serde_json::Value =
            serde_json::from_slice(&workspace_oci_config(&plan).unwrap()).unwrap();
        assert_eq!(config["linux"]["cgroupsPath"], "/workload/workspace");
    }

    #[test]
    fn the_image_root_allows_setuid_only_with_docker_on() {
        assert_eq!(root_overlay_flags(true), libc::MS_NODEV);
        assert_eq!(root_overlay_flags(false), libc::MS_NOSUID | libc::MS_NODEV);
    }

    /// #5464: with Docker on the workload may become root through the
    /// image's own `sudo`; without, the container keeps no-new-privileges.
    /// Init holds only SETUID and SETGID either way, and nothing the workload
    /// writes can be setuid.
    #[test]
    fn the_workspace_container_lets_sudo_raise_root_only_with_docker_on() {
        let plan = test_workspace_plan();
        for may_become_root in [true, false] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_cw(&plan, false, may_become_root).unwrap(),
            )
            .unwrap();
            let process = &config["process"];
            assert_eq!(process["noNewPrivileges"], !may_become_root);
            let bounding = if may_become_root {
                serde_json::json!(codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES)
            } else {
                serde_json::json!(["CAP_SETGID", "CAP_SETUID"])
            };
            assert_eq!(process["capabilities"]["bounding"], bounding);
            for held in ["effective", "permitted"] {
                assert_eq!(
                    process["capabilities"][held],
                    serde_json::json!(["CAP_SETGID", "CAP_SETUID"]),
                    "{held}"
                );
            }
            let mounts = config["mounts"].as_array().unwrap();
            for writable in [WORKSPACE_PATH, plan.identity.home.as_str(), "/tmp"] {
                let mount = mounts
                    .iter()
                    .find(|mount| mount["destination"] == writable)
                    .unwrap_or_else(|| panic!("{writable} is mounted"));
                assert!(
                    mount["options"]
                        .as_array()
                        .unwrap()
                        .contains(&serde_json::json!("nosuid")),
                    "{writable}"
                );
            }
        }
    }

    #[test]
    fn workspace_init_is_a_read_only_sealed_bind_not_overlay_content() {
        let plan = test_workspace_plan();
        let config: serde_json::Value =
            serde_json::from_slice(&workspace_oci_config(&plan).unwrap()).unwrap();
        assert_eq!(
            config["process"]["args"],
            serde_json::json!([CONTAINER_INIT_PATH, "workspace-init"])
        );
        let mounts = config["mounts"].as_array().unwrap();
        let runtime = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_INIT_PATH)
            .unwrap();
        assert_eq!(runtime["source"], INIT_PATH);
        assert_eq!(
            runtime["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "exec"])
        );
        let run = mounts
            .iter()
            .find(|mount| mount["destination"] == "/run")
            .unwrap();
        assert_eq!(
            run["options"],
            serde_json::json!(["nosuid", "noexec", "nodev", "mode=0755", "size=16m"])
        );
        let plan_mount = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_PLAN_PATH)
            .unwrap();
        assert_eq!(plan_mount["source"], ACTIVE_WORKSPACE_PLAN_PATH);
        assert_eq!(
            plan_mount["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        let install_state = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_INSTALL_STATE_PATH)
            .unwrap();
        assert_eq!(install_state["source"], INSTALL_STATE_PATH);
        assert_eq!(
            install_state["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        let machine_id = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_MACHINE_ID_DESTINATION)
            .unwrap();
        assert_eq!(machine_id["source"], CONTAINER_MACHINE_ID_PATH);
        assert_eq!(
            machine_id["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        let resolver = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_RESOLV_CONF_DESTINATION)
            .unwrap();
        assert_eq!(resolver["source"], CONTAINER_RESOLV_CONF_PATH);
        assert_eq!(
            resolver["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        let home = mounts
            .iter()
            .find(|mount| mount["destination"] == plan.identity.home)
            .unwrap();
        assert_eq!(home["source"], HOME_MERGED_PATH);
        let codex_home = mounts
            .iter()
            .find(|mount| mount["destination"] == crate::CODEX_GUEST_HOME_PATH)
            .unwrap();
        assert_eq!(codex_home["source"], PERSISTENT_CODEX_HOME_PATH);
        assert_eq!(
            codex_home["options"],
            serde_json::json!(["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"])
        );
        let docker_runtime = mounts
            .iter()
            .find(|mount| mount["destination"] == CONTAINER_DOCKER_RUNTIME_PATH)
            .unwrap();
        assert_eq!(docker_runtime["source"], DOCKER_RUNTIME_PATH);
        assert_eq!(
            docker_runtime["options"],
            serde_json::json!(["rbind", "rw", "nosuid", "nodev", "noexec"])
        );
        // Socket forwards may reach the Docker directory, so it is the only
        // mount at or under it (#5608).
        let docker_runtime_children = mounts
            .iter()
            .filter(|mount| {
                let destination = mount["destination"].as_str().unwrap_or_default();
                destination == CONTAINER_DOCKER_RUNTIME_PATH
                    || destination.starts_with(&format!("{CONTAINER_DOCKER_RUNTIME_PATH}/"))
            })
            .count();
        assert_eq!(docker_runtime_children, 1);
        assert!(mounts.iter().all(|mount| {
            let source = mount["source"].as_str().unwrap_or_default();
            source != "/var/run/docker.sock"
                && source != "/run/docker.sock"
                && source != "/run/containerd/containerd.sock"
                && source != "/var/run/containerd/containerd.sock"
        }));
        assert_eq!(
            config["process"]["capabilities"]["effective"],
            serde_json::json!(["CAP_SETGID", "CAP_SETUID"])
        );
        assert_eq!(
            config["process"]["capabilities"]["ambient"],
            serde_json::json!([])
        );
        assert_eq!(
            config["linux"]["namespaces"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|namespace| namespace["type"] == "network")
                .collect::<Vec<_>>(),
            vec![&serde_json::json!({
                "type": "network",
                "path": NETWORK_NAMESPACE_PATH
            })]
        );
        assert!(
            config["linux"]["devices"]
                .as_array()
                .unwrap()
                .iter()
                .all(|device| device["path"] != "/dev/net/tun")
        );
    }

    #[test]
    fn cw_image_mount_is_read_only_outside_workspace_and_home() {
        let plan = test_workspace_plan();
        let config: serde_json::Value =
            serde_json::from_slice(&workspace_oci_config_with_cw(&plan, true, false).unwrap())
                .unwrap();
        let mounts = config["mounts"].as_array().unwrap();
        let selected = mounts
            .iter()
            .filter(|mount| mount["destination"] == CW_RUNTIME_ROOT)
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0]["source"],
            crate::cw_runtime_live::LIVE_RUNTIME_VIEW
        );
        assert_eq!(
            selected[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "exec"])
        );
        assert!(!CW_RUNTIME_ROOT.starts_with(&plan.identity.home));
        assert!(!CW_RUNTIME_ROOT.starts_with(WORKSPACE_PATH));
        let launcher = mounts
            .iter()
            .filter(|mount| mount["destination"] == crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER)
            .collect::<Vec<_>>();
        assert_eq!(launcher.len(), 1);
        assert_eq!(
            launcher[0]["source"],
            format!("{}/cw", crate::cw_runtime_live::LIVE_RUNTIME_VIEW)
        );
        assert_eq!(
            launcher[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "exec"])
        );
        assert!(!crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER.starts_with(&plan.identity.home));
        assert!(!crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER.starts_with(WORKSPACE_PATH));
        let legacy: serde_json::Value =
            serde_json::from_slice(&workspace_oci_config_with_cw(&plan, false, false).unwrap())
                .unwrap();
        assert!(
            legacy["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|mount| mount["destination"] != CW_RUNTIME_ROOT
                    && mount["destination"] != crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER)
        );
    }

    #[test]
    fn workspace_machine_id_is_stable_per_environment_without_image_identity_reuse() {
        let first = GuestIdentity {
            vm_id: uuid::Uuid::parse_str("20cf5e9e-5615-4f51-ae28-20d228223cc3").unwrap(),
            generation: 1,
        };
        let restarted = GuestIdentity {
            generation: 2,
            ..first.clone()
        };
        let second = GuestIdentity {
            vm_id: uuid::Uuid::parse_str("341eed6a-1529-4d77-a922-d185c58408da").unwrap(),
            generation: 1,
        };

        assert_eq!(first.machine_id(), "20cf5e9e56154f51ae2820d228223cc3\n");
        assert_eq!(restarted.machine_id(), first.machine_id());
        assert_ne!(second.machine_id(), first.machine_id());
    }

    #[test]
    fn boot_without_setup_requires_an_exact_persisted_oci_plan() {
        assert!(require_persisted_workspace_plan(None).is_err());
        let plan = test_workspace_plan();
        assert_eq!(
            require_persisted_workspace_plan(Some(plan.clone())).unwrap(),
            plan
        );
        let active = plan
            .clone()
            .with_managed_credential_clients(codewire_access::ManagedCredentialClients::default())
            .unwrap();
        assert!(require_persisted_workspace_plan(Some(active.clone())).is_err());
        let temporary = TempDir::new().unwrap();
        let ordinary_path = temporary.path().join("ordinary.json");
        let active_path = temporary.path().join("active.json");
        assert!(persist_workspace_plan_at(&ordinary_path, &active).is_err());
        assert!(persist_active_workspace_plan_at(&active_path, &plan).is_err());
        assert!(!ordinary_path.exists());
        assert!(!active_path.exists());
        persist_workspace_plan_at(&ordinary_path, &plan).unwrap();
        persist_active_workspace_plan_at(&active_path, &active).unwrap();
        assert!(persist_workspace_plan_at(&ordinary_path, &active).is_err());
        assert!(persist_active_workspace_plan_at(&active_path, &plan).is_err());
        assert_eq!(fs::read(ordinary_path).unwrap(), plan.encode().unwrap());
        assert_eq!(fs::read(active_path).unwrap(), active.encode().unwrap());
    }

    #[test]
    fn overlay_upper_inherits_the_admitted_root_directory_mode() {
        let temporary = TempDir::new().unwrap();
        let lower = temporary.path().join("lower");
        let upper = temporary.path().join("upper");
        fs::create_dir(&lower).unwrap();
        fs::create_dir(&upper).unwrap();
        fs::set_permissions(&lower, fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(&upper, fs::Permissions::from_mode(0o700)).unwrap();

        inherit_root_directory_metadata(&lower, &upper).unwrap();

        let lower_metadata = fs::symlink_metadata(&lower).unwrap();
        let upper_metadata = fs::symlink_metadata(&upper).unwrap();
        assert_eq!(upper_metadata.uid(), lower_metadata.uid());
        assert_eq!(upper_metadata.gid(), lower_metadata.gid());
        assert_eq!(upper_metadata.permissions().mode() & 0o7777, 0o751);
    }

    #[test]
    fn workspace_completion_messages_are_digest_only_and_plan_bound() {
        let mut plan = test_workspace_plan();
        plan.install_command = "attacker-install-canary".to_owned();
        plan.startup_script = "attacker-startup-canary".to_owned();
        let ready = workspace_ready_message(&plan).unwrap();
        let install = install_completion(&plan).unwrap();
        let acknowledgement = workspace_install_acknowledgement(&plan).unwrap();
        for message in [&ready, &install, &acknowledgement] {
            assert!(message.len() <= WORKSPACE_READY_LIMIT);
            let message = std::str::from_utf8(message).unwrap();
            assert!(!message.contains("attacker-install-canary"));
            assert!(!message.contains("attacker-startup-canary"));
        }
        assert!(
            std::str::from_utf8(&ready)
                .unwrap()
                .starts_with("CWREADY1 ")
        );
        assert!(
            std::str::from_utf8(&install)
                .unwrap()
                .starts_with("codewire-workspace-install-v1 ")
        );
        assert!(valid_install_state(PENDING_INSTALL_STATE));
        assert!(valid_install_state(&install));
        assert!(!valid_install_state(
            b"codewire-workspace-install-v1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        ));
        assert!(valid_workspace_owner_marker(
            b"codewire-workspace-owner-v4 oci 1000:998\n"
        ));
        assert!(valid_workspace_owner_marker(
            b"codewire-workspace-owner-v3 oci 1000:998\n"
        ));
        assert!(!valid_workspace_owner_marker(
            b"codewire-workspace-owner-v4 oci 01000:998\n"
        ));
        assert!(!valid_workspace_owner_marker(
            b"codewire-workspace-owner-v2 oci 1000:998\n"
        ));
        assert!(!valid_workspace_owner_marker(
            b"codewire-workspace-owner-v2 foundation 0:0\n"
        ));
        assert!(!valid_workspace_owner_marker(
            b"codewire-workspace-owner-v1\n"
        ));
    }

    /// With interception, the workload's own environment holds the selected
    /// Anthropic form's placeholder and no base URL, even where the image set
    /// one, so its processes reach the real host through the front door with
    /// the same value the daemon's sessions hold (#3999). Without it, the
    /// plan is the plain projection, base URL included.
    #[test]
    fn an_intercepted_workload_plan_holds_the_placeholder_and_no_base_url() {
        use codewire_access::{
            AnthropicPlaceholderPrefix, CapabilitySlot, CredentialPlaceholder, EnvironmentId,
            Interception, ManagedCredentialClients, PLACEHOLDER_KEY_BYTES, PlaceholderKey,
        };
        let placeholder = CredentialPlaceholder::derive(
            &PlaceholderKey::from_slice(&[7; PLACEHOLDER_KEY_BYTES]).unwrap(),
            &EnvironmentId::parse("environment-a").unwrap(),
            &CapabilitySlot::parse("anthropic").unwrap(),
        );
        let expected = placeholder.with_anthropic_prefix(AnthropicPlaceholderPrefix::OAuth);
        let interception = Interception::new(Some(placeholder.clone()));
        let mut image = test_workspace_plan();
        image
            .environment
            .push("ANTHROPIC_BASE_URL=https://image.example".to_owned());
        let anthropic = ManagedCredentialClients::from_profile_slots(["anthropic"]).unwrap();
        for (clients, variable) in [
            (anthropic, "ANTHROPIC_AUTH_TOKEN"),
            (
                anthropic.with_anthropic_subscription_token().unwrap(),
                "CLAUDE_CODE_OAUTH_TOKEN",
            ),
        ] {
            let named = |plan: &WorkspacePlan, name: &str| {
                plan.environment
                    .iter()
                    .filter_map(|entry| entry.split_once('='))
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.to_owned())
            };
            let intercepted = image
                .clone()
                .with_intercepted_managed_credential_clients(clients, Some(&interception))
                .unwrap();
            assert_eq!(
                named(&intercepted, variable).as_deref(),
                Some(expected.as_str())
            );
            for absent in ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"] {
                assert_eq!(named(&intercepted, absent), None, "{variable}: {absent}");
            }

            let plain = image
                .clone()
                .with_managed_credential_clients(clients)
                .unwrap();
            assert!(named(&plain, "ANTHROPIC_BASE_URL").is_some());
            assert_ne!(named(&plain, variable).as_deref(), Some(expected.as_str()));
        }
    }

    #[test]
    fn workspace_install_identity_survives_selected_client_update_and_clear() {
        let ordinary = test_workspace_plan();
        let selected = ordinary
            .clone()
            .with_managed_credential_clients(
                codewire_access::ManagedCredentialClients::from_profile_slots([
                    "codex",
                    "openai",
                    "anthropic",
                    "ssh",
                ])
                .unwrap(),
            )
            .unwrap();
        let cleared = ordinary
            .clone()
            .with_managed_credential_clients(codewire_access::ManagedCredentialClients::default())
            .unwrap();
        let changed_selection = ordinary
            .clone()
            .with_managed_credential_clients(
                codewire_access::ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap(),
            )
            .unwrap();
        for (first, next) in [
            (&selected, &cleared),
            (&cleared, &selected),
            (&selected, &changed_selection),
        ] {
            let temporary = TempDir::new().unwrap();
            let marker = temporary.path().join("install.state");
            prepare_install_state_at(&marker).unwrap();
            publish_install_completion_at(&marker, first).unwrap();
            let original = fs::read(&marker).unwrap();
            assert!(
                !workspace_install_required(&marker, next)
                    .expect("client selection does not change the installed ordinary plan")
            );
            complete_workspace_install(
                &marker,
                next,
                Instant::now() + TEST_STARTUP_DEADLINE,
                &AtomicBool::new(false),
                |_| panic!("source-only change must not repeat installation sync"),
            )
            .unwrap();
            assert_eq!(fs::read(&marker).unwrap(), original);
            assert_ne!(
                workspace_ready_message(first).unwrap(),
                workspace_ready_message(next).unwrap()
            );
            assert_ne!(
                workspace_install_acknowledgement(first).unwrap(),
                workspace_install_acknowledgement(next).unwrap()
            );
            for (old, expected) in [
                (
                    workspace_ready_message(first).unwrap(),
                    workspace_ready_message(next).unwrap(),
                ),
                (
                    workspace_install_acknowledgement(first).unwrap(),
                    workspace_install_acknowledgement(next).unwrap(),
                ),
            ] {
                let (mut reader, mut writer) = UnixStream::pair().unwrap();
                reader.set_nonblocking(true).unwrap();
                writer.write_all(&old).unwrap();
                assert!(
                    advance_workspace_readiness(&mut reader, &expected, &mut Vec::new()).is_err()
                );
            }
        }
        assert_eq!(
            install_completion(&selected).unwrap(),
            install_completion(&ordinary).unwrap()
        );
        for change in 0..5 {
            let mut changed = ordinary.clone();
            match change {
                0 => {
                    changed
                        .environment
                        .push("DECLARED=changed-project-value".into());
                    changed.explicit_environment_keys.push("DECLARED".into());
                }
                1 => changed.install_command = "changed installation".into(),
                2 => changed.startup_script = "changed startup".into(),
                3 => changed.root_generation = "c".repeat(64),
                4 => changed.project_sha256 = "d".repeat(64),
                _ => unreachable!(),
            }
            let changed = changed
                .with_managed_credential_clients(
                    codewire_access::ManagedCredentialClients::default(),
                )
                .unwrap();
            let temporary = TempDir::new().unwrap();
            let marker = temporary.path().join("install.state");
            prepare_install_state_at(&marker).unwrap();
            publish_install_completion_at(&marker, &selected).unwrap();
            let original = fs::read(&marker).unwrap();
            assert!(workspace_install_required(&marker, &changed).is_err());
            assert!(publish_install_completion_at(&marker, &changed).is_err());
            assert_eq!(fs::read(&marker).unwrap(), original);
        }
    }

    #[test]
    fn workspace_install_completion_is_private_to_each_intact_generation() {
        let temporary = TempDir::new().unwrap();
        let first = temporary.path().join("first/install.state");
        let second = temporary.path().join("second/install.state");
        fs::create_dir(first.parent().unwrap()).unwrap();
        fs::create_dir(second.parent().unwrap()).unwrap();
        let mut plan = test_workspace_plan();
        plan.install_command = "printf install".to_owned();
        prepare_install_state_at(&first).unwrap();
        assert!(workspace_install_required(&first, &plan).unwrap());
        publish_install_completion_at(&first, &plan).unwrap();
        for _ in 0..2 {
            // Stop/start and crash-after-ack recovery keep this same root.
            prepare_install_state_at(&first).unwrap();
            assert!(!workspace_install_required(&first, &plan).unwrap());
            publish_install_completion_at(&first, &plan).unwrap();
        }
        // A new or reconstructed root cannot inherit the shared state's old
        // completion. Returning to an intact prior root retains its completion.
        prepare_install_state_at(&second).unwrap();
        assert!(workspace_install_required(&second, &plan).unwrap());
        assert!(!workspace_install_required(&first, &plan).unwrap());
        let metadata = fs::symlink_metadata(&first).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o400);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(INSTALL_STATE_PATH, "/generation/install.state");
        plan.startup_script = "different-plan-canary".to_owned();
        let error = workspace_install_required(&first, &plan).unwrap_err();
        assert!(!format!("{error:#}").contains("different-plan-canary"));
        assert!(publish_install_completion_at(&first, &plan).is_err());
    }

    #[test]
    fn workspace_install_marker_rejects_links_writable_files_and_untrusted_bytes() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        prepare_install_state_at(&marker).unwrap();
        let link = temporary.path().join("link");
        std::os::unix::fs::symlink(&marker, &link).unwrap();
        assert!(prepare_install_state_at(&link).is_err());
        assert!(workspace_install_required(&link, &test_workspace_plan()).is_err());
        let hardlink = temporary.path().join("hardlink");
        fs::hard_link(&marker, &hardlink).unwrap();
        assert!(read_install_state(&marker).is_err());
        fs::remove_file(&hardlink).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_install_state(&marker).is_err());
        for bytes in [
            b"marker-canary\n".as_slice(),
            &[b'x'; WORKSPACE_READY_LIMIT + 1],
        ] {
            write_durable(&marker, bytes, 0o400).unwrap();
            let error = read_install_state(&marker).unwrap_err();
            assert!(!format!("{error:#}").contains("marker-canary"));
        }
    }

    #[test]
    fn workspace_install_filesystems_are_synced_before_marker_and_not_again_on_restart() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        let plan = test_workspace_plan();
        prepare_install_state_at(&marker).unwrap();
        let mut synced = Vec::new();
        complete_workspace_install(
            &marker,
            &plan,
            Instant::now() + TEST_STARTUP_DEADLINE,
            &AtomicBool::new(false),
            |path| {
                assert!(workspace_install_required(&marker, &plan)?);
                synced.push(path.to_path_buf());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            synced,
            [PathBuf::from("/generation"), PathBuf::from("/state")]
        );
        assert!(!workspace_install_required(&marker, &plan).unwrap());
        complete_workspace_install(
            &marker,
            &plan,
            Instant::now() + TEST_STARTUP_DEADLINE,
            &AtomicBool::new(false),
            |_| panic!("completed root must not reinstall or resync"),
        )
        .unwrap();
    }

    #[test]
    fn workspace_install_sync_failure_or_cancellation_leaves_pending() {
        for fail_at in [0, 1] {
            let temporary = TempDir::new().unwrap();
            let marker = temporary.path().join("install.state");
            let plan = test_workspace_plan();
            prepare_install_state_at(&marker).unwrap();
            let mut calls = 0;
            let result = complete_workspace_install(
                &marker,
                &plan,
                Instant::now() + TEST_STARTUP_DEADLINE,
                &AtomicBool::new(false),
                |_| {
                    let current = calls;
                    calls += 1;
                    ensure!(current != fail_at, "closed sync failure");
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(calls, fail_at + 1);
            assert!(workspace_install_required(&marker, &plan).unwrap());
        }
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        let plan = test_workspace_plan();
        prepare_install_state_at(&marker).unwrap();
        let canceled = AtomicBool::new(false);
        let mut calls = 0;
        assert!(
            complete_workspace_install(
                &marker,
                &plan,
                Instant::now() + TEST_STARTUP_DEADLINE,
                &canceled,
                |_| {
                    calls += 1;
                    canceled.store(true, Ordering::Release);
                    Ok(())
                }
            )
            .is_err()
        );
        assert_eq!(calls, 1);
        assert!(workspace_install_required(&marker, &plan).unwrap());
    }

    #[test]
    fn workspace_install_failed_sync_sends_no_success_ack() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        let plan = test_workspace_plan();
        prepare_install_state_at(&marker).unwrap();
        let mut protocol =
            WorkspaceStartupProtocol::new(&plan, |_| anyhow::bail!("closed sync failure")).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        child.set_nonblocking(true).unwrap();
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        assert!(
            protocol
                .advance(
                    &mut parent,
                    &plan,
                    &marker,
                    Instant::now() + TEST_STARTUP_DEADLINE,
                    &AtomicBool::new(false)
                )
                .is_err()
        );
        assert!(workspace_install_required(&marker, &plan).unwrap());
        assert_eq!(
            child.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn workspace_install_ack_follows_durable_completion_and_precedes_ready() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        prepare_install_state_at(&marker).unwrap();
        let plan = test_workspace_plan();
        let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        child
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let canceled = AtomicBool::new(false);
        let deadline = Instant::now() + TEST_STARTUP_DEADLINE;
        let completion = install_completion(&plan).unwrap();
        child.write_all(&completion[..10]).unwrap();
        assert_eq!(
            protocol
                .advance(&mut parent, &plan, &marker, deadline, &canceled)
                .unwrap(),
            WorkspaceReadiness::Pending
        );
        assert!(workspace_install_required(&marker, &plan).unwrap());
        child.write_all(&completion[10..]).unwrap();
        assert_eq!(
            protocol
                .advance(&mut parent, &plan, &marker, deadline, &canceled)
                .unwrap(),
            WorkspaceReadiness::Pending
        );
        assert!(!workspace_install_required(&marker, &plan).unwrap());
        let expected = workspace_install_acknowledgement(&plan).unwrap();
        let mut received = vec![0; expected.len()];
        child.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
        assert!(protocol.installed);
        child
            .write_all(&workspace_ready_message(&plan).unwrap())
            .unwrap();
        assert_eq!(
            protocol
                .advance(&mut parent, &plan, &marker, deadline, &canceled)
                .unwrap(),
            WorkspaceReadiness::Ready
        );
    }

    #[test]
    fn workspace_install_ack_is_not_sent_when_persistence_fails() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("missing");
        let plan = test_workspace_plan();
        let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        child.set_nonblocking(true).unwrap();
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        assert!(
            protocol
                .advance(
                    &mut parent,
                    &plan,
                    &marker,
                    Instant::now() + TEST_STARTUP_DEADLINE,
                    &AtomicBool::new(false)
                )
                .is_err()
        );
        assert!(!protocol.installed);
        assert_eq!(
            child.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn workspace_install_parent_cancellation_or_deadline_sends_no_ack_and_keeps_pending() {
        for canceled in [false, true] {
            let temporary = TempDir::new().unwrap();
            let marker = temporary.path().join("install.state");
            prepare_install_state_at(&marker).unwrap();
            let plan = test_workspace_plan();
            let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
            let (mut parent, mut child) = UnixStream::pair().unwrap();
            parent.set_nonblocking(true).unwrap();
            child.set_nonblocking(true).unwrap();
            child
                .write_all(&install_completion(&plan).unwrap())
                .unwrap();
            let deadline = if canceled {
                Instant::now() + Duration::from_secs(1)
            } else {
                Instant::now()
            };
            assert!(
                protocol
                    .advance(
                        &mut parent,
                        &plan,
                        &marker,
                        deadline,
                        &AtomicBool::new(canceled)
                    )
                    .is_err()
            );
            assert_eq!(
                child.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(workspace_install_required(&marker, &plan).unwrap());
        }
    }

    #[test]
    fn workspace_startup_spawn_failure_does_not_replay_completed_install_on_restart() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        let mut plan = test_workspace_plan();
        plan.install_command = "printf install".to_owned();
        plan.startup_script = "printf startup".to_owned();
        prepare_install_state_at(&marker).unwrap();
        let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        protocol
            .advance(
                &mut parent,
                &plan,
                &marker,
                Instant::now() + TEST_STARTUP_DEADLINE,
                &AtomicBool::new(false),
            )
            .unwrap();
        assert!(
            start_workspace_script::<()>(&plan, |_, _, _, _| anyhow::bail!("closed spawn failure"))
                .is_err()
        );
        let failure = WORKSPACE_FAILURE_FRAMES
            .iter()
            .find(|(_, stage)| *stage == "workspace-startup-failed")
            .unwrap();
        child.write_all(failure.0).unwrap();
        assert_eq!(
            protocol
                .advance(
                    &mut parent,
                    &plan,
                    &marker,
                    Instant::now() + TEST_STARTUP_DEADLINE,
                    &AtomicBool::new(false)
                )
                .unwrap(),
            WorkspaceReadiness::Failed("workspace-startup-failed")
        );
        prepare_install_state_at(&marker).unwrap();
        assert!(!workspace_install_required(&marker, &plan).unwrap());
    }

    #[test]
    fn workspace_install_protocol_rejects_early_ready_wrong_plan_and_replayed_completion() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        prepare_install_state_at(&marker).unwrap();
        let plan = test_workspace_plan();
        let mut different = plan.clone();
        different.install_command = "wrong-plan-canary".to_owned();
        for invalid in [
            workspace_ready_message(&plan).unwrap(),
            install_completion(&different).unwrap(),
        ] {
            let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
            let (mut parent, mut child) = UnixStream::pair().unwrap();
            parent.set_nonblocking(true).unwrap();
            child.write_all(&invalid).unwrap();
            let error = protocol
                .advance(
                    &mut parent,
                    &plan,
                    &marker,
                    Instant::now() + TEST_STARTUP_DEADLINE,
                    &AtomicBool::new(false),
                )
                .unwrap_err();
            assert!(!format!("{error:#}").contains("wrong-plan-canary"));
            assert!(workspace_install_required(&marker, &plan).unwrap());
        }
        let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + TEST_STARTUP_DEADLINE;
        let canceled = AtomicBool::new(false);
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        protocol
            .advance(&mut parent, &plan, &marker, deadline, &canceled)
            .unwrap();
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        assert!(
            protocol
                .advance(&mut parent, &plan, &marker, deadline, &canceled)
                .is_err()
        );
    }

    #[test]
    fn workspace_install_ack_loss_retains_durable_completion_without_claiming_ready() {
        let temporary = TempDir::new().unwrap();
        let marker = temporary.path().join("install.state");
        prepare_install_state_at(&marker).unwrap();
        let plan = test_workspace_plan();
        let mut protocol = WorkspaceStartupProtocol::new(&plan, |_| Ok(())).unwrap();
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        child
            .write_all(&install_completion(&plan).unwrap())
            .unwrap();
        child.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(
            protocol
                .advance(
                    &mut parent,
                    &plan,
                    &marker,
                    Instant::now() + TEST_STARTUP_DEADLINE,
                    &AtomicBool::new(false)
                )
                .is_err()
        );
        assert!(!protocol.installed);
        assert!(!workspace_install_required(&marker, &plan).unwrap());
    }

    #[test]
    fn workspace_install_exchange_requires_exact_ack_and_obeys_cancellation_and_deadline() {
        let plan = test_workspace_plan();
        for reply in [
            workspace_ready_message(&plan).unwrap(),
            b"ack-canary\n".to_vec(),
            Vec::new(),
        ] {
            let (mut parent, mut child) = UnixStream::pair().unwrap();
            parent.write_all(&reply).unwrap();
            parent.shutdown(std::net::Shutdown::Write).unwrap();
            let error = exchange_workspace_install_acknowledgement(
                &mut child,
                &plan,
                Instant::now() + Duration::from_secs(1),
                &AtomicBool::new(false),
            )
            .unwrap_err();
            assert!(!format!("{error:#}").contains("ack-canary"));
        }
        for (deadline, canceled) in [
            (Instant::now(), false),
            (Instant::now() + Duration::from_secs(1), true),
        ] {
            let (mut parent, mut child) = UnixStream::pair().unwrap();
            parent.set_nonblocking(true).unwrap();
            assert!(
                exchange_workspace_install_acknowledgement(
                    &mut child,
                    &plan,
                    deadline,
                    &AtomicBool::new(canceled)
                )
                .is_err()
            );
            assert_eq!(
                parent.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent
            .write_all(&workspace_install_acknowledgement(&plan).unwrap())
            .unwrap();
        exchange_workspace_install_acknowledgement(
            &mut child,
            &plan,
            Instant::now() + Duration::from_secs(1),
            &AtomicBool::new(false),
        )
        .unwrap();
        let mut completion = vec![0; install_completion(&plan).unwrap().len()];
        parent.read_exact(&mut completion).unwrap();
        assert_eq!(completion, install_completion(&plan).unwrap());
    }

    #[test]
    fn workspace_install_wait_reaps_success_and_reports_closed_failure() {
        for (script, expected_success) in [
            ("exit 0", true),
            ("printf install-output-canary; exit 7", false),
        ] {
            let child = Command::new("/bin/sh")
                .args(["-c", script])
                .env_clear()
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let result = wait_workspace_install(
                child,
                None,
                Instant::now() + Duration::from_secs(2),
                &AtomicBool::new(false),
            );
            assert_eq!(result.is_ok(), expected_success);
            if let Err(error) = result {
                assert!(!format!("{error:#}").contains("install-output-canary"));
            }
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
        }
    }

    #[test]
    fn workspace_install_timeout_and_cancellation_kill_and_reap_the_exact_process_group() {
        for canceled in [false, true] {
            let child = Command::new("/bin/sh")
                .args(["-c", "trap '' TERM; /bin/sleep 60 & wait"])
                .env_clear()
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let start = Instant::now();
            let result = wait_workspace_install(
                child,
                None,
                start + Duration::from_millis(60),
                &AtomicBool::new(canceled),
            );
            assert!(result.is_err());
            assert!(start.elapsed() < Duration::from_secs(2));
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
        }
    }

    #[test]
    fn workspace_startup_spawns_per_boot_without_a_readiness_or_restart_promise() {
        let mut plan = test_workspace_plan();
        assert!(
            start_workspace_script::<()>(&plan, |_, _, _, _| panic!(
                "empty startup must not spawn"
            ))
            .unwrap()
            .is_none()
        );
        plan.startup_script = "printf startup-canary".to_owned();
        let mut spawns = 0;
        for _boot in 0..2 {
            assert_eq!(
                start_workspace_script(&plan, |received, args, cwd, _| {
                    assert_eq!(received, &plan);
                    assert_eq!(
                        args,
                        [
                            plan.identity.shell.clone(),
                            "-lc".to_owned(),
                            plan.startup_script.clone()
                        ]
                    );
                    assert_eq!(cwd, plan.session_cwd);
                    spawns += 1;
                    Ok("background child")
                })
                .unwrap(),
                Some("background child")
            );
        }
        assert_eq!(spawns, 2);
        let error =
            start_workspace_script::<()>(&plan, |_, _, _, _| anyhow::bail!("closed spawn failure"))
                .unwrap_err();
        assert!(!format!("{error:#}").contains("startup-canary"));
        assert!(
            WORKSPACE_FAILURE_FRAMES
                .iter()
                .any(|(_, stage)| *stage == "workspace-startup-failed")
        );
    }

    #[test]
    fn workspace_readiness_requires_one_exact_fixed_length_message() {
        let expected = workspace_ready_message(&test_workspace_plan()).unwrap();
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let midpoint = expected.len() / 2;
        writer.write_all(&expected[..midpoint]).unwrap();
        let mut received = Vec::new();
        assert_eq!(
            advance_workspace_readiness(&mut reader, &expected, &mut received).unwrap(),
            WorkspaceReadiness::Pending
        );
        writer.write_all(&expected[midpoint..]).unwrap();
        assert_eq!(
            advance_workspace_readiness(&mut reader, &expected, &mut received).unwrap(),
            WorkspaceReadiness::Ready
        );

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let failure = WORKSPACE_FAILURE_FRAMES
            .iter()
            .copied()
            .find(|(_, stage)| *stage == "workspace-workload-failed")
            .unwrap();
        writer.write_all(&failure.0[..8]).unwrap();
        let mut received = Vec::new();
        assert_eq!(
            advance_workspace_readiness(&mut reader, &expected, &mut received).unwrap(),
            WorkspaceReadiness::Pending
        );
        writer.write_all(&failure.0[8..]).unwrap();
        assert_eq!(
            advance_workspace_readiness(&mut reader, &expected, &mut received).unwrap(),
            WorkspaceReadiness::Failed(failure.1)
        );

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        writer.write_all(&expected).unwrap();
        writer.write_all(b"forged-suffix").unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        let error =
            advance_workspace_readiness(&mut reader, &expected, &mut Vec::new()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "trusted workspace readiness message is invalid"
        );
    }

    #[test]
    fn setup_header_is_seed_size_digest_generation_and_architecture_bound() {
        use std::io::Cursor;

        use crate::{SETUP_ALIGNMENT, SetupBlob};

        let architecture = match std::env::consts::ARCH {
            "x86_64" => SetupArchitecture::Amd64,
            "aarch64" => SetupArchitecture::Arm64,
            other => panic!("unsupported test architecture {other}"),
        };
        let project_sha256 = Sha256Value::calculate(b"{}");
        let manifest_sha256 = Sha256Value::calculate(b"manifest");
        let root_generation =
            crate::oci_root_generation(project_sha256, manifest_sha256, architecture);
        let header = SetupHeader::layout(
            root_generation,
            manifest_sha256,
            architecture,
            SetupBlob {
                size: 2,
                sha256: project_sha256,
            },
            SetupBlob {
                size: 2,
                sha256: Sha256Value::calculate(b"{}"),
            },
            Vec::new(),
        )
        .unwrap();
        let header_bytes = header.encode().unwrap();
        let binding = SetupBinding::new(
            header.total_bytes,
            root_generation,
            Sha256Value::calculate(&header_bytes),
        )
        .unwrap();
        let mut pack = header_bytes;
        pack.resize(header.total_bytes as usize, 0);
        assert_eq!(
            verify_setup_header(&mut Cursor::new(&pack), binding).unwrap(),
            header
        );

        let mut truncated = pack.clone();
        truncated.truncate(truncated.len() - SETUP_ALIGNMENT as usize);
        assert!(verify_setup_header(&mut Cursor::new(truncated), binding).is_err());

        let mut corrupt = pack;
        corrupt[100] ^= 1;
        assert!(verify_setup_header(&mut Cursor::new(corrupt), binding).is_err());

        let wrong_generation = SetupBinding::new(
            header.total_bytes,
            Sha256Value::calculate(b"other-root"),
            binding.header_sha256(),
        )
        .unwrap();
        let mut exact = header.encode().unwrap();
        exact.resize(header.total_bytes as usize, 0);
        assert!(verify_setup_header(&mut Cursor::new(exact), wrong_generation).is_err());
    }

    #[test]
    fn child_output_collection_is_bounded_and_reaps_a_timeout() {
        let mut child = Command::new("/usr/bin/printf")
            .arg("bounded")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        // Only a hang reaches this deadline: the collection returns once the
        // child exits, and the short deadline below is the one under test
        // (#4066: a busy runner took over 1 s to run printf).
        let (status, output) =
            wait_for_bounded_child_output(&mut child, &mut stdout, 64, Duration::from_secs(30))
                .unwrap()
                .unwrap();
        assert!(status.success());
        assert_eq!(output, b"bounded");

        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        assert!(
            wait_for_bounded_child_output(&mut child, &mut stdout, 64, Duration::from_millis(20),)
                .unwrap()
                .is_none()
        );
        assert!(child.try_wait().unwrap().is_some());
    }

    #[derive(Default)]
    struct RecordingPoweroff {
        events: Vec<&'static str>,
        fail_emit: bool,
    }

    impl PoweroffOperations for RecordingPoweroff {
        fn persist_marker(&mut self) -> Result<()> {
            self.events.push("persist");
            Ok(())
        }

        fn emit_marker(&mut self) -> Result<()> {
            self.events.push("emit");
            if self.fail_emit {
                bail!("emit failed")
            }
            Ok(())
        }

        fn signal_init(&mut self) -> Result<()> {
            self.events.push("signal");
            Ok(())
        }
    }

    #[test]
    fn poweroff_signals_only_after_durable_and_emitted_acceptance() {
        let mut operations = RecordingPoweroff::default();
        request_poweroff(&mut operations).unwrap();
        assert_eq!(operations.events, ["persist", "emit", "signal"]);

        let mut operations = RecordingPoweroff {
            fail_emit: true,
            ..RecordingPoweroff::default()
        };
        assert!(request_poweroff(&mut operations).is_err());
        assert_eq!(operations.events, ["persist", "emit"]);
    }

    #[test]
    fn daemon_transport_accepts_only_the_host_cid() {
        assert!(is_host_cid(VMADDR_CID_HOST));
        assert!(!is_host_cid(VMADDR_CID_ANY));
        assert!(!is_host_cid(3));
        assert!(!is_host_cid(u32::MAX));
    }

    #[test]
    fn persistent_home_overlay_allows_only_the_generation_changing_contract() {
        assert_eq!(
            persistent_home_overlay_options(Path::new("/run/codewire/root/lower/root")),
            concat!(
                "lowerdir=/run/codewire/root/lower/root,",
                "upperdir=/state/home,workdir=/state/home-work,",
                "index=off,metacopy=off,redirect_dir=off,xino=off,nfs_export=off"
            )
        );
    }

    #[test]
    fn network_startup_failures_are_fixed_bounded_progress_stages() {
        let mut stages = NETWORK_AGENT_FAILURE_STAGES.to_vec();
        stages.push(NETWORK_AGENT_GENERIC_FAILURE_STAGE);
        stages.push(NETWORK_AGENT_HOST_FAILURE_STAGE);
        let original_len = stages.len();
        stages.sort_unstable();
        stages.dedup();
        assert_eq!(stages.len(), original_len);
        for stage in stages {
            assert!(!stage.is_empty() && stage.len() <= 32);
            assert!(
                stage
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            );
            let parsed = GuestBootStage::from_persisted(stage)
                .expect("network agent failure stage must parse");
            assert!(parsed.is_failure() && parsed.is_terminal());
            assert_eq!(parsed.network_failure_stage(), Some(stage));
        }
    }

    #[test]
    fn network_handshake_statuses_are_fixed_and_bounded() {
        let mut statuses = NETWORK_STATUS_VALUES.to_vec();
        let original_len = statuses.len();
        statuses.sort_unstable();
        statuses.dedup();
        assert_eq!(statuses.len(), original_len);
        for status in &statuses {
            assert!(!status.is_empty() && status.len() <= 32);
            assert!(
                status
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            );
        }
        for failure in [
            GuestHandshakeError::ReadHello,
            GuestHandshakeError::AuthenticateHello,
            GuestHandshakeError::WriteAcknowledgement,
            GuestHandshakeError::ReadReady,
            GuestHandshakeError::AuthenticateReady,
            GuestHandshakeError::Session,
        ] {
            assert!(NETWORK_STATUS_VALUES.contains(&handshake_status(failure)));
            assert!(NETWORK_AGENT_FAILURE_STAGES.contains(&handshake_failure_stage(failure)));
        }
    }

    #[test]
    fn rejected_guest_connections_yield_at_the_bounded_budget() {
        let wake = Arc::new(CountingWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let mut context = TaskContext::from_waker(&waker);
        let mut rejected = 0;

        for _ in 1..HOST_ONLY_REJECTION_BUDGET {
            assert!(!rejected_connection_requires_yield(
                &mut rejected,
                &mut context
            ));
        }
        assert_eq!(wake.0.load(Ordering::Relaxed), 0);
        assert!(rejected_connection_requires_yield(
            &mut rejected,
            &mut context
        ));
        assert_eq!(rejected, HOST_ONLY_REJECTION_BUDGET);
        assert_eq!(wake.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn unified_root_generation_and_docker_bind_mounts_match_legacy_flags_and_fail_closed_on_symlinks()
     {
        let root = tempfile::tempdir().unwrap();
        let generations = root.path().join("state-generations");
        let gen_mount = root.path().join("generation");
        let generation = "b".repeat(64);
        let mut recorded = Vec::new();

        mount_unified_root_generation_at(
            &generations,
            &generation,
            &gen_mount,
            |source, target, kind, flags, data| {
                recorded.push((
                    source.to_owned(),
                    target.to_owned(),
                    kind.to_owned(),
                    flags,
                    data.to_owned(),
                ));
                Ok(())
            },
        )
        .unwrap();

        let expected_backing = generations.join(&generation);
        assert_eq!(
            fs::symlink_metadata(&expected_backing)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].0, expected_backing.to_str().unwrap());
        assert_eq!(recorded[0].1, gen_mount.to_str().unwrap());
        assert_eq!(recorded[0].2, "none");
        assert_eq!(recorded[0].3, libc::MS_BIND);
        assert_eq!(
            recorded[1].3,
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOATIME
                | libc::MS_NODIRATIME
        );

        // Invalid generation identifiers fail closed before touching the filesystem.
        for bad in ["", "../escape", &"B".repeat(64), &"a".repeat(63)] {
            assert!(
                mount_unified_root_generation_at(&generations, bad, &gen_mount, |_, _, _, _, _| {
                    panic!("mount must not be called for invalid generation")
                })
                .is_err()
            );
        }

        // Symlinked generation directory or target mount fails closed.
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let symlink_gen = "c".repeat(64);
        std::os::unix::fs::symlink(&outside, generations.join(&symlink_gen)).unwrap();
        assert!(
            mount_unified_root_generation_at(
                &generations,
                &symlink_gen,
                &gen_mount,
                |_, _, _, _, _| panic!("mount must not follow symlinked backing dir")
            )
            .is_err()
        );

        // Unified Docker bind mount clears nosuid/nodev to match legacy mount_docker_data.
        let docker_backing = root.path().join("state-docker");
        let docker_mount = root.path().join("var-lib-docker");
        let mut docker_recorded = Vec::new();
        mount_unified_docker_data_at(
            &docker_backing,
            &docker_mount,
            |source, target, kind, flags, data| {
                docker_recorded.push((
                    source.to_owned(),
                    target.to_owned(),
                    kind.to_owned(),
                    flags,
                    data.to_owned(),
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(docker_recorded.len(), 2);
        assert_eq!(docker_recorded[0].0, docker_backing.to_str().unwrap());
        assert_eq!(docker_recorded[0].1, docker_mount.to_str().unwrap());
        assert_eq!(docker_recorded[0].3, libc::MS_BIND);
        assert_eq!(
            docker_recorded[1].3,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOATIME | libc::MS_NODIRATIME
        );
        assert_eq!(docker_recorded[1].3 & (libc::MS_NOSUID | libc::MS_NODEV), 0);

        let symlink_docker = root.path().join("docker-link");
        std::os::unix::fs::symlink(&outside, &symlink_docker).unwrap();
        assert!(
            mount_unified_docker_data_at(&symlink_docker, &docker_mount, |_, _, _, _, _| {
                panic!("mount must not follow symlinked docker dir")
            })
            .is_err()
        );

        // /state itself mounts ext4 with nosuid, nodev, noatime, nodiratime, and errors=remount-ro.
        let state_mount = root.path().join("state-mount");
        let mut state_recorded = Vec::new();
        mount_state_at(
            Path::new("/dev/vda"),
            &state_mount,
            |source, target, kind, flags, data| {
                state_recorded.push((
                    source.to_owned(),
                    target.to_owned(),
                    kind.to_owned(),
                    flags,
                    data.to_owned(),
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(state_recorded.len(), 1);
        assert_eq!(state_recorded[0].0, "/dev/vda");
        assert_eq!(state_recorded[0].1, state_mount.to_str().unwrap());
        assert_eq!(state_recorded[0].2, "ext4");
        assert_eq!(
            state_recorded[0].3,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME
        );
        assert_eq!(state_recorded[0].4, "errors=remount-ro");
    }

    #[test]
    fn hosted_non_docker_non_systemd_image_disallows_root_even_with_docker_disk() {
        let non_docker_root = tempfile::tempdir().unwrap();
        let decision = decide_docker_activation(true, true, non_docker_root.path());
        assert_eq!(decision, DockerActivation::SkippedMissingTooling);
        let docker_active = matches!(decision, DockerActivation::Active);
        assert!(!allow_workspace_root(docker_active, false));
        assert!(allow_workspace_root(docker_active, true));

        // Local VMs still fail closed when Docker was requested without tooling.
        assert_eq!(
            decide_docker_activation(true, false, non_docker_root.path()),
            DockerActivation::MissingToolingError
        );
        assert_eq!(
            decide_docker_activation(false, false, non_docker_root.path()),
            DockerActivation::Disabled
        );

        // An image carrying Docker tooling activates Docker and allows root.
        let docker_root = tempfile::tempdir().unwrap();
        fs::create_dir_all(docker_root.path().join("usr/local/bin")).unwrap();
        fs::create_dir_all(docker_root.path().join("usr/sbin")).unwrap();
        fs::write(docker_root.path().join("usr/local/bin/dockerd"), b"").unwrap();
        fs::write(docker_root.path().join("usr/sbin/xtables-nft-multi"), b"").unwrap();
        let active = decide_docker_activation(true, true, docker_root.path());
        assert_eq!(active, DockerActivation::Active);
        assert!(allow_workspace_root(
            matches!(active, DockerActivation::Active),
            false
        ));
    }

    #[test]
    fn confidential_boot_forbids_local_vsock_daemon_and_untrusted_seed_docker_or_root() {
        assert!(
            ensure_local_daemon_permitted(
                "console=ttyS0 codewire.hosted=1 codewire.confidential=1"
            )
            .is_err(),
            "local host-authenticated vsock daemon must fail closed on confidential cmdline"
        );
        ensure_local_daemon_permitted("console=ttyS0 codewire.hosted=1")
            .expect("non-confidential hosted boot may run local vsock daemon");

        assert!(
            !confidential_docker_activation(true),
            "untrusted CWSEED1 docker_data_disk=true must be ignored in confidential boots"
        );
        assert!(!confidential_docker_activation(false));
        assert!(
            !allow_workspace_root(confidential_docker_activation(true), false),
            "untrusted CWSEED1 docker_data_disk=true must not elevate allow_root"
        );
    }
}
