//! Full Codewire hosted-guest [`VmmBackend`] for `cw-metal-worker` (#8109 Gate 1).
//!
//! Enabled when `CW_METAL_GUEST_RUNTIME_ROOT` is configured on a worker node.
//! Spawns a per-VM unprivileged supervisor subprocess (dropped to the VM's
//! dedicated `uid_slot` `200000+` with empty capability sets and
//! `PR_SET_NO_NEW_PRIVS=1`) that boots the production Codewire workspace guest
//! (`cw-daemon` + `sshd` + `cw-egress` broker) via
//! `codewire_local_vmm::pod_runtime::metal_guest`. Exposes each VM's hybrid
//! vsock socket at `<vm_state_dir>/vsock.sock` so
//! `GET /v1/vms/{vm_id}/connect/{daemon|ssh}` tunnels directly into the guest.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write as _;
use std::net::SocketAddrV4;
use std::os::unix::fs::{PermissionsExt as _, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use codewire_local_vmm::pod_runtime::metal_guest::{
    GOLDEN_MANIFEST_FILE, GoldenSnapshotManifest, MetalHostedGuestConfig, MetalHostedStandbySpec,
    MetalHostedVmSpec, PreAdmittedMetalRuntime, activate_metal_hosted_standby,
    boot_metal_hosted_from_golden_snapshot, boot_metal_hosted_standby, boot_metal_hosted_vm,
    capture_metal_hosted_golden_snapshot, compute_golden_snapshot_key,
    metal_hosted_state_disk_exists, pre_admit_metal_hosted_runtime, prune_stale_golden_snapshots,
    seed_empty_state_disk_from_template, stage_golden_snapshot_into_engine_root,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Notify;

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::error::WorkerError;
use crate::types::LaunchMode;
use crate::uid_pool::DEFAULT_UID_BASE;
use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

/// Internal argv[1] sentinel for the per-VM unprivileged hosted-guest supervisor child.
pub const HOSTED_SUPERVISOR_ARG: &str = "__metal-hosted-supervisor";

/// Env var enabling full Codewire hosted-guest boot (points to `/opt/codewire/runtime`).
pub const CW_METAL_GUEST_RUNTIME_ROOT_ENV: &str = "CW_METAL_GUEST_RUNTIME_ROOT";
/// Optional path to the `cw` binary for per-VM `__network-worker` broker spawns.
pub const CW_METAL_CW_BINARY_ENV: &str = "CW_METAL_CW_BINARY";
/// Directory containing the read-only published workspace image disk (`/image`).
pub const CW_METAL_WORKSPACE_IMAGE_DIR_ENV: &str = "CW_METAL_WORKSPACE_IMAGE_DIR";
/// Canonical workspace image reference matching the staged image disk.
pub const CW_METAL_WORKSPACE_IMAGE_ENV: &str = "CW_METAL_WORKSPACE_IMAGE";
/// Published workspace image disk ID (`CODEWIRE_IMAGE_DISK_ID`).
pub const CW_METAL_IMAGE_DISK_ID_ENV: &str = "CW_METAL_IMAGE_DISK_ID";
/// Published workspace image disk build ID (`CODEWIRE_IMAGE_DISK_BUILD_ID`).
pub const CW_METAL_IMAGE_DISK_BUILD_ID_ENV: &str = "CW_METAL_IMAGE_DISK_BUILD_ID";
/// Comma-separated `IPv4:port` platform peers allowed through the host network worker.
pub const CW_METAL_PLATFORM_PEERS_ENV: &str = "CW_METAL_PLATFORM_PEERS";
/// Directory containing internal TLS roots for workspace binding.
pub const CW_METAL_BINDING_TLS_ROOTS_DIR_ENV: &str = "CW_METAL_BINDING_TLS_ROOTS_DIR";
/// Optional comma-separated list of local warm-pool shapes
/// (`count:vcpus:memory_mib:disk_gib`, e.g. `2:1:1024:120,1:2:8192:120`).
/// Each standby VM boots full `HostedWorkspaceInit::Systemd` with zero tenant
/// state and waits at the vsock `hosted::hand_over` gate.
pub const CW_METAL_WARM_POOL_SHAPES_ENV: &str = "CW_METAL_WARM_POOL_SHAPES";
/// Opt-in flag (`true`/`1`/`yes`) enabling automatic content-addressed
/// pre-handover golden snapshots (`vm.snapshot` + `vm.restore` with
/// `memory_restore_mode=copyonwrite`) to eliminate the ~2.9s kernel+initrd
/// cold boot with 0 idle RAM.
pub const CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV: &str = "CW_METAL_AUTO_GOLDEN_SNAPSHOT";

/// Maximum total standby VMs allowed per worker node.
const MAX_WARM_POOL_TOTAL: usize = 16;
/// Disjoint UID offset above `CW_METAL_UID_BASE` reserved for warm-pool standby slots.
const WARM_POOL_UID_OFFSET: u32 = 10_000;
/// Disjoint UID offset above `CW_METAL_UID_BASE` reserved for golden snapshot capture.
const GOLDEN_UID_OFFSET: u32 = 20_000;
/// Backoff after a failed standby boot before retrying refill.
const WARM_POOL_RETRY_BACKOFF: Duration = Duration::from_secs(5);

const HOSTED_PASSTHROUGH_ENV_KEYS: &[&str] = &[
    "CODEWIRE_WORKSPACE_BINDING_URL",
    "CODEWIRE_WORKSPACE_BINDING_ADDR",
    "CODEWIRE_EGRESS_STREAM_ADDR",
    "CODEWIRE_API_ADDR",
    "CODEWIRE_MESH_ADDR",
    "CODEWIRE_DERP_ADDR",
    "CODEWIRE_CLUSTER_DNS_IP",
];

const SUPERVISOR_STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum HostedSupervisorCommand {
    ColdBoot {
        config: MetalHostedGuestConfig,
        spec: MetalHostedVmSpec,
    },
    Standby {
        config: MetalHostedGuestConfig,
        standby: MetalHostedStandbySpec,
    },
    CaptureGolden {
        config: MetalHostedGuestConfig,
        standby: MetalHostedStandbySpec,
        output_dir: PathBuf,
        key: String,
    },
    RestoreGolden {
        config: MetalHostedGuestConfig,
        spec: MetalHostedVmSpec,
        manifest: Box<GoldenSnapshotManifest>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostedSupervisorActivate {
    spec: MetalHostedVmSpec,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum HostedSupervisorReply {
    Standby {
        pid: u32,
    },
    Captured {
        key: String,
    },
    Ready {
        pid: u32,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
    },
    Error {
        message: String,
    },
}

fn write_supervisor_reply(reply: &HostedSupervisorReply) -> anyhow::Result<()> {
    let line = serde_json::to_string(reply)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

/// Entrypoint for the unprivileged per-VM hosted-guest supervisor child.
///
/// Reads a single line-delimited JSON [`HostedSupervisorCommand`] from stdin
/// (so tokens never appear in argv or `/proc/<pid>/environ`). In `cold_boot`
/// mode it boots and activates immediately; in `standby` mode it boots an
/// unclaimed `HostedWorkspaceInit::Systemd` VM with zero tenant state, writes
/// `{"status":"standby"}`, and waits for one [`HostedSupervisorActivate`] JSON
/// line on stdin before handing over tenant settings + tokens.
pub async fn run_hosted_supervisor_from_stdin() -> anyhow::Result<()> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut first_line = String::new();
    let n = stdin
        .read_line(&mut first_line)
        .await
        .context("read hosted supervisor command from stdin")?;
    anyhow::ensure!(n > 0, "hosted supervisor stdin closed before command");
    let cmd: HostedSupervisorCommand =
        serde_json::from_str(first_line.trim()).context("decode hosted supervisor command")?;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("install SIGTERM handler")?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("install SIGINT handler")?;

    let vm = match cmd {
        HostedSupervisorCommand::ColdBoot { config, spec } => {
            match boot_metal_hosted_vm(&config, &spec).await {
                Ok(vm) => vm,
                Err(err) => {
                    let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                        message: err.to_string(),
                    });
                    return Err(anyhow!(err));
                }
            }
        }
        HostedSupervisorCommand::CaptureGolden {
            config,
            standby,
            output_dir,
            key,
        } => {
            match capture_metal_hosted_golden_snapshot(&config, &standby, &output_dir, key).await {
                Ok(manifest) => {
                    write_supervisor_reply(&HostedSupervisorReply::Captured { key: manifest.key })?;
                    return Ok(());
                }
                Err(err) => {
                    let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                        message: err.to_string(),
                    });
                    return Err(anyhow!(err));
                }
            }
        }
        HostedSupervisorCommand::RestoreGolden {
            config,
            spec,
            manifest,
        } => match boot_metal_hosted_from_golden_snapshot(&config, &spec, &manifest).await {
            Ok(vm) => vm,
            Err(err) => {
                let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                    message: err.to_string(),
                });
                return Err(anyhow!(err));
            }
        },
        HostedSupervisorCommand::Standby { config, standby } => {
            let standby_vm = match boot_metal_hosted_standby(&config, &standby).await {
                Ok(vm) => vm,
                Err(err) => {
                    let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                        message: err.to_string(),
                    });
                    return Err(anyhow!(err));
                }
            };
            write_supervisor_reply(&HostedSupervisorReply::Standby {
                pid: standby_vm.pid(),
            })?;

            let mut activate_line = String::new();
            let read_res = tokio::select! {
                res = stdin.read_line(&mut activate_line) => Some(res),
                _ = sigterm.recv() => None,
                _ = sigint.recv() => None,
            };
            let Some(Ok(bytes)) = read_res.filter(|r| matches!(r, Ok(n) if *n > 0)) else {
                let _ = standby_vm.stop().await;
                return Ok(());
            };
            let _ = bytes;
            let activate: HostedSupervisorActivate =
                match serde_json::from_str(activate_line.trim()) {
                    Ok(activate) => activate,
                    Err(err) => {
                        let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                            message: format!("decode hosted supervisor activate: {err}"),
                        });
                        let _ = standby_vm.stop().await;
                        return Err(anyhow!(err));
                    }
                };
            match activate_metal_hosted_standby(standby_vm, &config, &activate.spec).await {
                Ok(vm) => vm,
                Err(err) => {
                    let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                        message: err.to_string(),
                    });
                    return Err(anyhow!(err));
                }
            }
        }
    };

    write_supervisor_reply(&HostedSupervisorReply::Ready {
        pid: vm.pid(),
        api_socket: vm.api_socket().to_path_buf(),
        vsock_socket: vm.vsock_socket().to_path_buf(),
    })?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    let _ = vm.stop().await;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WarmPoolShape {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmPoolTarget {
    pub count: usize,
    pub shape: WarmPoolShape,
}

/// Parse `CW_METAL_WARM_POOL_SHAPES` (`count:vcpus:memory_mib:disk_gib,...`).
pub fn parse_warm_pool_shapes(raw: &str) -> anyhow::Result<Vec<WarmPoolTarget>> {
    let mut targets = Vec::new();
    let mut total = 0usize;
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split(':').collect();
        anyhow::ensure!(
            parts.len() == 4,
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: invalid entry {entry:?} (expected count:vcpus:memory_mib:disk_gib)"
        );
        let count: usize = parts[0].parse().with_context(|| {
            format!("{CW_METAL_WARM_POOL_SHAPES_ENV}: invalid count in {entry:?}")
        })?;
        let vcpus: u32 = parts[1].parse().with_context(|| {
            format!("{CW_METAL_WARM_POOL_SHAPES_ENV}: invalid vcpus in {entry:?}")
        })?;
        let memory_mib: u32 = parts[2].parse().with_context(|| {
            format!("{CW_METAL_WARM_POOL_SHAPES_ENV}: invalid memory_mib in {entry:?}")
        })?;
        let disk_gib: u32 = parts[3].parse().with_context(|| {
            format!("{CW_METAL_WARM_POOL_SHAPES_ENV}: invalid disk_gib in {entry:?}")
        })?;
        anyhow::ensure!(
            count > 0 && vcpus > 0 && memory_mib >= 512 && disk_gib >= 2,
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: out-of-range values in {entry:?}"
        );
        total = total.saturating_add(count);
        anyhow::ensure!(
            total <= MAX_WARM_POOL_TOTAL,
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: total standby count {total} exceeds max {MAX_WARM_POOL_TOTAL}"
        );
        targets.push(WarmPoolTarget {
            count,
            shape: WarmPoolShape {
                vcpus,
                memory_mib,
                disk_gib,
            },
        });
    }
    Ok(targets)
}

struct StandbySupervisor {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    engine_root: PathBuf,
}

struct WarmPoolState {
    targets: Vec<WarmPoolTarget>,
    ready: Mutex<HashMap<WarmPoolShape, VecDeque<StandbySupervisor>>>,
    refill_notify: Notify,
    uid_base: u32,
    next_seq: AtomicU64,
}

struct GoldenSnapshotState {
    golden_root: PathBuf,
    uid_base: u32,
    next_seq: AtomicU64,
    queue: Mutex<VecDeque<(WarmPoolShape, String)>>,
    in_flight: Mutex<HashSet<String>>,
    active_keys: Mutex<BTreeSet<String>>,
    capture_notify: Notify,
}

impl GoldenSnapshotState {
    fn new(golden_root: PathBuf, uid_base: u32) -> Self {
        Self {
            golden_root,
            uid_base,
            next_seq: AtomicU64::new(0),
            queue: Mutex::new(VecDeque::new()),
            in_flight: Mutex::new(HashSet::new()),
            active_keys: Mutex::new(BTreeSet::new()),
            capture_notify: Notify::new(),
        }
    }

    fn snapshot_dir(&self, key: &str) -> PathBuf {
        self.golden_root.join(key)
    }

    fn has_ready(&self, key: &str) -> bool {
        self.snapshot_dir(key).join(GOLDEN_MANIFEST_FILE).is_file()
    }

    /// Enqueue a background golden capture for `(shape, key)` if not already
    /// cached on disk or in flight. Returns `true` if newly enqueued.
    fn enqueue_capture(&self, shape: WarmPoolShape, key: String) -> bool {
        self.active_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
        if self.has_ready(&key) {
            return false;
        }
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !in_flight.insert(key.clone()) {
            return false;
        }
        drop(in_flight);
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back((shape, key));
        self.capture_notify.notify_one();
        true
    }
}

struct ActiveHostedVm {
    child: Child,
    vsock_link: PathBuf,
}

/// [`VmmBackend`] booting full Codewire hosted guests (`cw-daemon` + `sshd` +
/// `cw-egress` broker) inside per-VM unprivileged supervisor subprocesses.
pub struct HostedGuestVmmBackend {
    state_root: PathBuf,
    config: MetalHostedGuestConfig,
    /// Immutable runtime artifacts + `cw-runtime` disk admitted once by the
    /// parent daemon and passed to each per-VM supervisor child for fast
    /// `FileIdentity + (ctime, mtime)` revalidation (#8109).
    pre_admitted_runtime: Arc<tokio::sync::OnceCell<Option<PreAdmittedMetalRuntime>>>,
    vms: Mutex<HashMapEntry>,
    /// Tracks each VM's short `<state_root>/r/<slot>` directory across
    /// `stop` -> `start` cycles so `destroy` always cleans it up with 0 leaks.
    engine_roots: Mutex<HashMap<String, PathBuf>>,
    warm_pool: Option<WarmPoolState>,
    golden_snapshots: Option<GoldenSnapshotState>,
}

type HashMapEntry = HashMap<String, ActiveHostedVm>;

impl HostedGuestVmmBackend {
    /// Load hosted-guest configuration from environment variables.
    ///
    /// Returns `Ok(None)` when `CW_METAL_GUEST_RUNTIME_ROOT` is unset or empty,
    /// keeping `cw-metal-worker` on bare `CloudHypervisorBackend`.
    pub fn from_env(state_root: PathBuf) -> anyhow::Result<Option<Self>> {
        let runtime_root = match std::env::var(CW_METAL_GUEST_RUNTIME_ROOT_ENV) {
            Ok(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
            _ => return Ok(None),
        };
        let cw_binary = std::env::var(CW_METAL_CW_BINARY_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| PathBuf::from(v.trim()))
            .unwrap_or_else(|| runtime_root.join("cw"));
        let image_disk_dir = std::env::var(CW_METAL_WORKSPACE_IMAGE_DIR_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| PathBuf::from(v.trim()))
            .unwrap_or_else(|| PathBuf::from("/image"));
        let workspace_image = required_env(CW_METAL_WORKSPACE_IMAGE_ENV)?;
        let image_disk_id = required_env(CW_METAL_IMAGE_DISK_ID_ENV)?;
        let image_disk_build_id = required_env(CW_METAL_IMAGE_DISK_BUILD_ID_ENV)?;
        let raw_peers = required_env(CW_METAL_PLATFORM_PEERS_ENV)?;
        let mut platform_peers = Vec::new();
        for entry in raw_peers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let addr: SocketAddrV4 = entry.parse().with_context(|| {
                format!("{CW_METAL_PLATFORM_PEERS_ENV}: invalid IPv4:port {entry:?}")
            })?;
            platform_peers.push(addr);
        }
        anyhow::ensure!(
            !platform_peers.is_empty(),
            "{CW_METAL_PLATFORM_PEERS_ENV} must contain at least one platform peer"
        );
        let binding_tls_roots_dir = std::env::var(CW_METAL_BINDING_TLS_ROOTS_DIR_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| PathBuf::from(v.trim()))
            .unwrap_or_else(|| PathBuf::from("/etc/codewire/binding-roots"));

        let mut hosted_env = BTreeMap::new();
        for key in HOSTED_PASSTHROUGH_ENV_KEYS {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                hosted_env.insert((*key).to_owned(), val.trim().to_owned());
            }
        }

        let config = MetalHostedGuestConfig {
            runtime_root,
            cw_binary,
            image_disk_dir,
            workspace_image,
            image_disk_id,
            image_disk_build_id,
            platform_peers,
            binding_tls_roots_dir,
            hosted_env,
            pre_admitted_runtime: None,
        };
        let base_uid = std::env::var("CW_METAL_UID_BASE")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_UID_BASE);
        let cpu_burst_max_vcpus = std::env::var("CW_METAL_CPU_BURST_MAX_VCPUS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let total_vcpus = std::env::var("CW_METAL_TOTAL_VCPUS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(256);
        let warm_pool = match std::env::var(CW_METAL_WARM_POOL_SHAPES_ENV) {
            Ok(raw) if !raw.trim().is_empty() => {
                let mut targets = parse_warm_pool_shapes(raw.trim())?;
                for target in &mut targets {
                    target.shape.vcpus = crate::manager::MetalVmManager::effective_burst_vcpus(
                        target.shape.vcpus,
                        false,
                        cpu_burst_max_vcpus,
                        total_vcpus,
                    );
                }
                if targets.is_empty() {
                    None
                } else {
                    Some(WarmPoolState {
                        targets,
                        ready: Mutex::new(HashMap::new()),
                        refill_notify: Notify::new(),
                        uid_base: base_uid.saturating_add(WARM_POOL_UID_OFFSET),
                        next_seq: AtomicU64::new(0),
                    })
                }
            }
            _ => None,
        };
        let golden_snapshots = std::env::var(CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV)
            .ok()
            .is_some_and(|raw| parse_bool_flag(&raw))
            .then(|| {
                GoldenSnapshotState::new(
                    state_root.join("golden"),
                    base_uid.saturating_add(GOLDEN_UID_OFFSET),
                )
            });
        Ok(Some(Self {
            state_root,
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            engine_roots: Mutex::new(HashMap::new()),
            warm_pool,
            golden_snapshots,
        }))
    }

    /// Start background tasks: warm-pool refill (when `CW_METAL_WARM_POOL_SHAPES`
    /// is configured) and automatic golden snapshot capture (when
    /// `CW_METAL_AUTO_GOLDEN_SNAPSHOT=true`).
    pub fn start_warm_pool(self: &Arc<Self>) {
        if let Some(pool) = &self.warm_pool {
            tracing::info!(
                shapes = ?pool.targets,
                "cw-metal-worker local systemd warm pool enabled"
            );
            let backend = Arc::clone(self);
            tokio::spawn(async move {
                backend.warm_pool_refill_loop().await;
            });
        }
        if let Some(golden) = &self.golden_snapshots {
            tracing::info!(
                golden_root = %golden.golden_root.display(),
                "cw-metal-worker automatic content-addressed golden snapshots enabled"
            );
            // Pre-enqueue any configured warm-pool shapes so golden snapshots
            // are captured immediately on startup and stale keys pruned.
            if let Some(pool) = &self.warm_pool {
                for target in &pool.targets {
                    if let Ok(key) = compute_golden_snapshot_key(
                        &self.config,
                        target.shape.vcpus,
                        target.shape.memory_mib,
                        target.shape.disk_gib,
                    ) {
                        golden.enqueue_capture(target.shape, key);
                    }
                }
            }
            let backend = Arc::clone(self);
            tokio::spawn(async move {
                backend.golden_snapshot_capture_loop().await;
            });
        }
    }

    async fn config_for_supervisor(&self) -> MetalHostedGuestConfig {
        let mut config = self.config.clone();
        config.pre_admitted_runtime = self
            .pre_admitted_runtime
            .get_or_init(|| async {
                let started = Instant::now();
                match pre_admit_metal_hosted_runtime(
                    &self.config.runtime_root,
                    &self.config.cw_binary,
                )
                .await
                {
                    Ok(pre) => {
                        tracing::info!(
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            cw_runtime_generation = %pre.cw_runtime_disk.generation,
                            "pre-admitted immutable metal-hosted runtime artifacts once for supervisor children"
                        );
                        Some(pre)
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "failed to pre-admit metal-hosted runtime artifacts; supervisor children will admit per launch"
                        );
                        None
                    }
                }
            })
            .await
            .clone();
        config
    }

    async fn golden_snapshot_capture_loop(self: Arc<Self>) {
        let Some(golden) = &self.golden_snapshots else {
            return;
        };
        loop {
            let next = {
                golden
                    .queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front()
            };
            let Some((shape, key)) = next else {
                golden.capture_notify.notified().await;
                continue;
            };
            if !golden.has_ready(&key) {
                match self.capture_golden_snapshot(shape, &key).await {
                    Ok(()) => {
                        let keep = golden
                            .active_keys
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        match prune_stale_golden_snapshots(&golden.golden_root, &keep) {
                            Ok(pruned) if pruned > 0 => {
                                tracing::info!(pruned, "pruned stale golden snapshot entries");
                            }
                            Ok(_) => {}
                            Err(err) => {
                                tracing::warn!(error = %err, "prune stale golden snapshots failed");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            ?shape,
                            key = %&key[..12.min(key.len())],
                            "automatic golden snapshot capture failed; cold boot will retry on next launch"
                        );
                    }
                }
            }
            golden
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        }
    }

    async fn capture_golden_snapshot(
        &self,
        shape: WarmPoolShape,
        key: &str,
    ) -> Result<(), WorkerError> {
        let golden = self
            .golden_snapshots
            .as_ref()
            .ok_or_else(|| WorkerError::Vmm("golden snapshots not enabled".into()))?;
        let seq = golden.next_seq.fetch_add(1, Ordering::Relaxed);
        let uid = golden
            .uid_base
            .saturating_add(u32::try_from(seq % 10_000).unwrap_or(0));
        let gid = uid;

        fs::create_dir_all(&golden.golden_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden root {}: {err}",
                golden.golden_root.display()
            ))
        })?;
        // 0711: root-owned, traversable by the capture UID for its own temp dir.
        fs::set_permissions(&golden.golden_root, fs::Permissions::from_mode(0o711)).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "chmod golden root {}: {err}",
                    golden.golden_root.display()
                ))
            },
        )?;

        let engine_root = self.state_root.join("r").join(format!("g{seq}"));
        self.prepare_engine_root(&engine_root, uid, gid, shape.disk_gib)?;
        let tmp_out = golden
            .golden_root
            .join(format!(".tmp-{}-{seq}", &key[..12.min(key.len())]));
        let _ = fs::remove_dir_all(&tmp_out);
        fs::create_dir_all(&tmp_out).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden staging dir {}: {err}",
                tmp_out.display()
            ))
        })?;
        fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod golden staging dir {}: {err}",
                tmp_out.display()
            ))
        })?;
        chown(&tmp_out, Some(uid), Some(gid)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chown golden staging dir {}: {err}",
                tmp_out.display()
            ))
        })?;

        let mut req_line = serde_json::to_string(&HostedSupervisorCommand::CaptureGolden {
            config: self.config_for_supervisor().await,
            standby: MetalHostedStandbySpec {
                engine_root: engine_root.clone(),
                vcpus: shape.vcpus,
                memory_mib: shape.memory_mib,
                disk_gib: shape.disk_gib,
            },
            output_dir: tmp_out.clone(),
            key: key.to_owned(),
        })
        .map_err(|err| WorkerError::Vmm(format!("encode capture_golden command: {err}")))?;
        req_line.push('\n');

        let mut child = match self.spawn_unprivileged_supervisor(uid, gid) {
            Ok(child) => child,
            Err(err) => {
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(err);
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(WorkerError::Vmm(format!(
                    "write capture_golden stdin: {err}"
                )));
            }
            let _ = stdin.shutdown().await;
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Vmm("capture_golden stdout missing".into()))?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let reply: HostedSupervisorReply = match reader.read_line(&mut line).await {
            Ok(0) => {
                let status = child.wait().await.ok();
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(WorkerError::Vmm(format!(
                    "capture_golden supervisor exited before reply (status: {status:?})"
                )));
            }
            Ok(_) => match serde_json::from_str(line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    stop_supervisor_child(child).await;
                    let _ = fs::remove_dir_all(&engine_root);
                    let _ = fs::remove_dir_all(&tmp_out);
                    return Err(WorkerError::Vmm(format!(
                        "decode capture_golden reply: {err}"
                    )));
                }
            },
            Err(err) => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(WorkerError::Vmm(format!(
                    "read capture_golden reply: {err}"
                )));
            }
        };
        let _ = child.wait().await;
        let _ = fs::remove_dir_all(&engine_root);

        match reply {
            HostedSupervisorReply::Captured { key: captured_key } if captured_key == key => {
                let final_dir = golden.snapshot_dir(key);
                if final_dir.exists() {
                    let _ = fs::remove_dir_all(&tmp_out);
                } else {
                    fs::rename(&tmp_out, &final_dir).map_err(|err| {
                        let _ = fs::remove_dir_all(&tmp_out);
                        WorkerError::Vmm(format!(
                            "publish golden snapshot {}: {err}",
                            final_dir.display()
                        ))
                    })?;
                }
                tracing::info!(
                    ?shape,
                    key = %&key[..12.min(key.len())],
                    "captured content-addressed pre-handover golden snapshot (0 idle RAM)"
                );
                Ok(())
            }
            HostedSupervisorReply::Error { message } => {
                let _ = fs::remove_dir_all(&tmp_out);
                Err(WorkerError::Vmm(format!(
                    "capture golden snapshot: {message}"
                )))
            }
            _ => {
                let _ = fs::remove_dir_all(&tmp_out);
                Err(WorkerError::Vmm(
                    "unexpected reply from capture_golden supervisor".into(),
                ))
            }
        }
    }

    async fn try_restore_golden_snapshot(
        &self,
        spec: &VmmLaunchSpec,
        claim_uid: &str,
        daemon_token: &str,
        egress_token: &str,
    ) -> Option<Result<VmmHandle, WorkerError>> {
        let golden = self.golden_snapshots.as_ref()?;
        let shape = WarmPoolShape {
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
        };
        let key = match compute_golden_snapshot_key(
            &self.config,
            shape.vcpus,
            shape.memory_mib,
            shape.disk_gib,
        ) {
            Ok(key) => key,
            Err(err) => {
                tracing::warn!(error = %err, "compute golden snapshot key failed");
                return None;
            }
        };
        if !golden.has_ready(&key) {
            golden.enqueue_capture(shape, key);
            return None;
        }

        let golden_dir = golden.snapshot_dir(&key);
        let engine_root = self.engine_root_for_slot(spec.uid_slot.slot_index);
        if metal_hosted_state_disk_exists(&engine_root) {
            // Never overwrite or delete a stopped VM's persistent state disk.
            return None;
        }
        if let Err(err) =
            self.prepare_engine_root_dir(&engine_root, spec.uid_slot.uid, spec.uid_slot.gid)
        {
            return Some(Err(err));
        }

        let t_stage = Instant::now();
        let (manifest, mem_mode, created_paths) =
            match stage_golden_snapshot_into_engine_root(&golden_dir, &engine_root) {
                Ok(staged) => staged,
                Err(err) => {
                    let _ = fs::remove_dir_all(&engine_root);
                    return Some(Err(WorkerError::Vmm(format!(
                        "stage golden snapshot {}: {err}",
                        golden_dir.display()
                    ))));
                }
            };
        for path in &created_paths {
            if let Err(err) = chown(path, Some(spec.uid_slot.uid), Some(spec.uid_slot.gid)) {
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "chown staged golden path {}: {err}",
                    path.display()
                ))));
            }
        }
        let stage_ms = t_stage.elapsed().as_millis();

        let vm_spec = MetalHostedVmSpec {
            engine_root: engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid: claim_uid.to_owned(),
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
            daemon_token: daemon_token.to_owned(),
            egress_token: egress_token.to_owned(),
        };
        let mut req_line = match serde_json::to_string(&HostedSupervisorCommand::RestoreGolden {
            config: self.config_for_supervisor().await,
            spec: vm_spec,
            manifest: Box::new(manifest),
        }) {
            Ok(line) => line,
            Err(err) => {
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "encode restore_golden request: {err}"
                ))));
            }
        };
        req_line.push('\n');

        let mut child =
            match self.spawn_unprivileged_supervisor(spec.uid_slot.uid, spec.uid_slot.gid) {
                Ok(child) => child,
                Err(err) => {
                    let _ = fs::remove_dir_all(&engine_root);
                    return Some(Err(err));
                }
            };
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "write restore_golden stdin: {err}"
                ))));
            }
            if let Err(err) = stdin.shutdown().await {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "close restore_golden stdin: {err}"
                ))));
            }
        }

        let Some(stdout) = child.stdout.take() else {
            stop_supervisor_child(child).await;
            let _ = fs::remove_dir_all(&engine_root);
            return Some(Err(WorkerError::Vmm(
                "restore_golden stdout missing".into(),
            )));
        };
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let reply: HostedSupervisorReply = match reader.read_line(&mut line).await {
            Ok(0) => {
                let status = child.wait().await.ok();
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "restore_golden supervisor for {} exited before ready (status: {status:?})",
                    spec.vm_id
                ))));
            }
            Ok(_) => match serde_json::from_str(line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    stop_supervisor_child(child).await;
                    let _ = fs::remove_dir_all(&engine_root);
                    return Some(Err(WorkerError::Vmm(format!(
                        "decode restore_golden reply for {}: {err}",
                        spec.vm_id
                    ))));
                }
            },
            Err(err) => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "read restore_golden reply for {}: {err}",
                    spec.vm_id
                ))));
            }
        };

        let (pid, api_socket, vsock_socket) = match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
            } => (pid, api_socket, vsock_socket),
            HostedSupervisorReply::Error { message } => {
                let _ = child.wait().await;
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "restore golden snapshot for {}: {message}",
                    spec.vm_id
                ))));
            }
            _ => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "unexpected reply restoring golden snapshot for {}",
                    spec.vm_id
                ))));
            }
        };

        let vsock_link = spec.vm_state_dir.join("vsock.sock");
        let _ = fs::remove_file(&vsock_link);
        if let Err(err) = symlink(&vsock_socket, &vsock_link) {
            stop_supervisor_child(child).await;
            let _ = fs::remove_dir_all(&engine_root);
            return Some(Err(WorkerError::Vmm(format!(
                "symlink vsock socket {}: {err}",
                vsock_link.display()
            ))));
        }

        let handle = VmmHandle { pid, api_socket };
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), engine_root);
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), ActiveHostedVm { child, vsock_link });
        tracing::info!(
            vm_id = %spec.vm_id,
            ?shape,
            key = %&key[..12.min(key.len())],
            mem_mode,
            stage_ms,
            "restored VM from content-addressed golden snapshot"
        );
        Some(Ok(handle))
    }

    async fn warm_pool_refill_loop(self: Arc<Self>) {
        let Some(pool) = &self.warm_pool else {
            return;
        };
        loop {
            let mut needed = None;
            {
                let guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                for target in &pool.targets {
                    let current = guard.get(&target.shape).map_or(0, VecDeque::len);
                    if current < target.count {
                        needed = Some(target.shape);
                        break;
                    }
                }
            }
            let Some(shape) = needed else {
                pool.refill_notify.notified().await;
                continue;
            };
            match self.spawn_standby_supervisor(shape).await {
                Ok(standby) => {
                    let mut guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.entry(shape).or_default().push_back(standby);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        ?shape,
                        "cw-metal-worker warm-pool standby boot failed; backing off"
                    );
                    tokio::time::sleep(WARM_POOL_RETRY_BACKOFF).await;
                }
            }
        }
    }

    fn prepare_engine_root_dir(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), WorkerError> {
        if let Some(parent) = engine_root.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                WorkerError::Vmm(format!(
                    "create hosted engine parent {}: {err}",
                    parent.display()
                ))
            })?;
            // 0711: root-owned, traversable by per-VM UIDs (200000+) without
            // allowing directory listing or writes to sibling VM slots.
            fs::set_permissions(parent, fs::Permissions::from_mode(0o711)).map_err(|err| {
                WorkerError::Vmm(format!(
                    "chmod hosted engine parent {}: {err}",
                    parent.display()
                ))
            })?;
        }
        fs::create_dir_all(engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        fs::set_permissions(engine_root, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        chown(engine_root, Some(uid), Some(gid)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chown hosted engine root {} to {}:{}: {err}",
                engine_root.display(),
                uid,
                gid
            ))
        })?;
        Ok(())
    }

    fn prepare_engine_root(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
        disk_gib: u32,
    ) -> Result<(), WorkerError> {
        self.prepare_engine_root_dir(engine_root, uid, gid)?;

        // Best-effort pre-seed of `state.raw` from the per-size sparse ext4
        // template (reflink/sparse clone in ~1-20 ms instead of ~350 ms
        // mkfs.ext4 per VM). On any failure, fall back to in-supervisor mkfs.
        let template_root = self.state_root.join("templates");
        let t_seed = Instant::now();
        match seed_empty_state_disk_from_template(&template_root, engine_root, disk_gib) {
            Ok(Some((state_disk, clone_mode))) => {
                let mut cur = state_disk.as_path();
                let mut to_chown = Vec::new();
                while cur != engine_root {
                    to_chown.push(cur.to_path_buf());
                    let Some(parent) = cur.parent() else {
                        break;
                    };
                    cur = parent;
                }
                for path in to_chown.iter().rev() {
                    if let Err(err) = chown(path, Some(uid), Some(gid)) {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "chown cloned state disk path failed; removing seeded disk"
                        );
                        let _ = fs::remove_file(&state_disk);
                        break;
                    }
                }
                tracing::info!(
                    disk_gib,
                    clone_mode,
                    seed_ms = t_seed.elapsed().as_millis(),
                    "seeded VM state.raw from pre-formatted sparse template"
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    disk_gib,
                    error = %err,
                    "state disk template seed failed; falling back to per-VM mkfs.ext4"
                );
            }
        }
        Ok(())
    }

    fn spawn_unprivileged_supervisor(&self, uid: u32, gid: u32) -> Result<Child, WorkerError> {
        let exe = std::env::current_exe()
            .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
        let mut cmd = Command::new(&exe);
        cmd.arg(HOSTED_SUPERVISOR_ARG)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // SAFETY: async-signal-safe syscalls only (setgroups, setresgid,
        // setresuid, prctl) dropping the child supervisor permanently to the
        // VM's unprivileged UID/GID with zero capabilities and NoNewPrivs=1.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresgid(gid, gid, gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresuid(uid, uid, uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()
            .map_err(|err| WorkerError::Vmm(format!("spawn hosted supervisor: {err}")))
    }

    async fn spawn_standby_supervisor(
        &self,
        shape: WarmPoolShape,
    ) -> Result<StandbySupervisor, WorkerError> {
        let pool = self
            .warm_pool
            .as_ref()
            .ok_or_else(|| WorkerError::Vmm("warm pool not configured".into()))?;
        let seq = pool.next_seq.fetch_add(1, Ordering::Relaxed);
        let slot_offset = u32::try_from(seq % 10_000).unwrap_or(0);
        let uid = pool.uid_base.saturating_add(slot_offset);
        let gid = uid;
        let engine_root = self.state_root.join("r").join(format!("w{seq}"));
        self.prepare_engine_root(&engine_root, uid, gid, shape.disk_gib)?;

        let mut child = self.spawn_unprivileged_supervisor(uid, gid)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::Vmm("standby supervisor stdin missing".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Vmm("standby supervisor stdout missing".into()))?;

        let mut req_line = serde_json::to_string(&HostedSupervisorCommand::Standby {
            config: self.config_for_supervisor().await,
            standby: MetalHostedStandbySpec {
                engine_root: engine_root.clone(),
                vcpus: shape.vcpus,
                memory_mib: shape.memory_mib,
                disk_gib: shape.disk_gib,
            },
        })
        .map_err(|err| WorkerError::Vmm(format!("encode standby command: {err}")))?;
        req_line.push('\n');

        if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
            stop_supervisor_child(child).await;
            let _ = fs::remove_dir_all(&engine_root);
            return Err(WorkerError::Vmm(format!("write standby command: {err}")));
        }
        if let Err(err) = stdin.flush().await {
            stop_supervisor_child(child).await;
            let _ = fs::remove_dir_all(&engine_root);
            return Err(WorkerError::Vmm(format!("flush standby command: {err}")));
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let reply: HostedSupervisorReply = match reader.read_line(&mut line).await {
            Ok(0) => {
                let status = child.wait().await.ok();
                let _ = fs::remove_dir_all(&engine_root);
                return Err(WorkerError::Vmm(format!(
                    "standby supervisor exited before ready (status: {status:?})"
                )));
            }
            Ok(_) => match serde_json::from_str(line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    stop_supervisor_child(child).await;
                    let _ = fs::remove_dir_all(&engine_root);
                    return Err(WorkerError::Vmm(format!("decode standby reply: {err}")));
                }
            },
            Err(err) => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                return Err(WorkerError::Vmm(format!("read standby reply: {err}")));
            }
        };

        match reply {
            HostedSupervisorReply::Standby { pid } => {
                tracing::info!(pid, ?shape, engine_root = %engine_root.display(), "warm-pool standby VM ready");
                Ok(StandbySupervisor {
                    child,
                    stdin,
                    stdout: reader,
                    engine_root,
                })
            }
            HostedSupervisorReply::Error { message } => {
                let _ = child.wait().await;
                let _ = fs::remove_dir_all(&engine_root);
                Err(WorkerError::Vmm(format!("boot standby VM: {message}")))
            }
            HostedSupervisorReply::Ready { .. } | HostedSupervisorReply::Captured { .. } => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                Err(WorkerError::Vmm(
                    "unexpected Ready/Captured reply from standby supervisor".into(),
                ))
            }
        }
    }

    fn take_warm_standby(&self, shape: WarmPoolShape) -> Option<StandbySupervisor> {
        let pool = self.warm_pool.as_ref()?;
        let mut popped_any = false;
        let mut live = None;
        loop {
            let next = {
                let mut guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                guard.get_mut(&shape).and_then(VecDeque::pop_front)
            };
            let Some(mut standby) = next else {
                break;
            };
            popped_any = true;
            if let Ok(Some(status)) = standby.child.try_wait() {
                tracing::info!(
                    ?shape,
                    ?status,
                    engine_root = %standby.engine_root.display(),
                    "discarded exited warm-pool standby VM before claim"
                );
                let _ = fs::remove_dir_all(&standby.engine_root);
                continue;
            }
            live = Some(standby);
            break;
        }
        if popped_any {
            pool.refill_notify.notify_one();
        }
        live
    }

    async fn activate_standby(
        &self,
        mut standby: StandbySupervisor,
        spec: &VmmLaunchSpec,
        claim_uid: &str,
        daemon_token: &str,
        egress_token: &str,
    ) -> Result<(Child, PathBuf, u32, PathBuf, PathBuf), WorkerError> {
        let vm_spec = MetalHostedVmSpec {
            engine_root: standby.engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid: claim_uid.to_owned(),
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
            daemon_token: daemon_token.to_owned(),
            egress_token: egress_token.to_owned(),
        };
        let mut line = serde_json::to_string(&HostedSupervisorActivate { spec: vm_spec })
            .map_err(|err| WorkerError::Vmm(format!("encode activate command: {err}")))?;
        line.push('\n');
        if let Err(err) = standby.stdin.write_all(line.as_bytes()).await {
            stop_supervisor_child(standby.child).await;
            let _ = fs::remove_dir_all(&standby.engine_root);
            return Err(WorkerError::Vmm(format!("write activate command: {err}")));
        }
        if let Err(err) = standby.stdin.shutdown().await {
            stop_supervisor_child(standby.child).await;
            let _ = fs::remove_dir_all(&standby.engine_root);
            return Err(WorkerError::Vmm(format!("close activate stdin: {err}")));
        }

        let mut reply_line = String::new();
        let reply: HostedSupervisorReply = match standby.stdout.read_line(&mut reply_line).await {
            Ok(0) => {
                let status = standby.child.wait().await.ok();
                let _ = fs::remove_dir_all(&standby.engine_root);
                return Err(WorkerError::Vmm(format!(
                    "warm standby for {} exited before ready (status: {status:?})",
                    spec.vm_id
                )));
            }
            Ok(_) => match serde_json::from_str(reply_line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    stop_supervisor_child(standby.child).await;
                    let _ = fs::remove_dir_all(&standby.engine_root);
                    return Err(WorkerError::Vmm(format!(
                        "decode warm standby reply for {}: {err}",
                        spec.vm_id
                    )));
                }
            },
            Err(err) => {
                stop_supervisor_child(standby.child).await;
                let _ = fs::remove_dir_all(&standby.engine_root);
                return Err(WorkerError::Vmm(format!(
                    "read warm standby reply for {}: {err}",
                    spec.vm_id
                )));
            }
        };

        match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
            } => Ok((
                standby.child,
                standby.engine_root,
                pid,
                api_socket,
                vsock_socket,
            )),
            HostedSupervisorReply::Error { message } => {
                let _ = standby.child.wait().await;
                let _ = fs::remove_dir_all(&standby.engine_root);
                Err(WorkerError::Vmm(format!(
                    "activate warm standby for {}: {message}",
                    spec.vm_id
                )))
            }
            HostedSupervisorReply::Standby { .. } | HostedSupervisorReply::Captured { .. } => {
                stop_supervisor_child(standby.child).await;
                let _ = fs::remove_dir_all(&standby.engine_root);
                Err(WorkerError::Vmm(format!(
                    "unexpected Standby/Captured reply activating {}",
                    spec.vm_id
                )))
            }
        }
    }

    fn engine_root_for_slot(&self, slot_index: u32) -> PathBuf {
        // Keep path short so `<engine_root>/vms/<uuid>/vsock.sock` stays well
        // below Linux's 108-byte `sun_path` limit.
        self.state_root.join("r").join(slot_index.to_string())
    }

    /// Resolve whether `launch` is resuming a stopped VM that already has a
    /// persistent `engine_root` / `state.raw` (`stop_vm -> start_vm`).
    ///
    /// Returns `(engine_root, allow_fresh_fast_paths)`: when an existing
    /// `engine_root` is tracked for `vm_id` or `state.raw` already exists on
    /// disk, warm-standby and golden-snapshot fast paths are disabled and the
    /// exact existing `engine_root` is reused so persistent workspace data is
    /// never overwritten or deleted.
    fn resolve_cold_boot_target(&self, vm_id: &str, slot_index: u32) -> (PathBuf, bool) {
        if let Some(existing) = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
        {
            return (existing, false);
        }
        let slot_root = self.engine_root_for_slot(slot_index);
        let allow_fast_paths = !metal_hosted_state_disk_exists(&slot_root);
        (slot_root, allow_fast_paths)
    }
}

fn parse_bool_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

fn required_env(key: &str) -> anyhow::Result<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            anyhow!("{key} must be set when {CW_METAL_GUEST_RUNTIME_ROOT_ENV} is configured")
        })
}

async fn stop_supervisor_child(mut child: Child) {
    if let Some(pid) = child.id() {
        // SAFETY: `pid` is our direct unprivileged child process.
        let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    }
    if tokio::time::timeout(SUPERVISOR_STOP_TIMEOUT, child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

#[async_trait]
impl VmmBackend for HostedGuestVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let creds_dir = spec.vm_state_dir.join("credentials");
        let daemon_token = fs::read_to_string(creds_dir.join("daemon.token"))
            .map_err(|err| WorkerError::Credentials(format!("read daemon.token: {err}")))?
            .trim()
            .to_owned();
        let egress_token = fs::read_to_string(creds_dir.join("egress.token"))
            .map_err(|err| WorkerError::Credentials(format!("read egress.token: {err}")))?
            .trim()
            .to_owned();
        let claim_uid = fs::read_to_string(spec.vm_state_dir.join("claim.uid"))
            .map_err(|err| WorkerError::Vmm(format!("read claim.uid: {err}")))?
            .trim()
            .to_owned();

        let (cold_boot_engine_root, allow_fresh_fast_paths) =
            self.resolve_cold_boot_target(&spec.vm_id, spec.uid_slot.slot_index);

        // Fast paths (warm-pool standby & golden snapshot) apply ONLY to fresh
        // ColdBoot creates with no existing engine_root / state.raw. On a
        // stop_vm -> start_vm resume, skip both and reuse the stopped VM's
        // existing engine_root so persistent workspace state is preserved.
        if matches!(spec.launch_mode, LaunchMode::ColdBoot) && allow_fresh_fast_paths {
            let shape = WarmPoolShape {
                vcpus: spec.resources.vcpus,
                memory_mib: spec.resources.memory_mib,
                disk_gib: spec.resources.disk_gib,
            };
            if let Some(standby) = self.take_warm_standby(shape) {
                match self
                    .activate_standby(standby, spec, &claim_uid, &daemon_token, &egress_token)
                    .await
                {
                    Ok((child, engine_root, pid, api_socket, vsock_socket)) => {
                        let vsock_link = spec.vm_state_dir.join("vsock.sock");
                        let _ = fs::remove_file(&vsock_link);
                        if let Err(err) = symlink(&vsock_socket, &vsock_link) {
                            stop_supervisor_child(child).await;
                            let _ = fs::remove_dir_all(&engine_root);
                            return Err(WorkerError::Vmm(format!(
                                "symlink vsock socket {}: {err}",
                                vsock_link.display()
                            )));
                        }
                        let handle = VmmHandle { pid, api_socket };
                        self.engine_roots
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(spec.vm_id.clone(), engine_root);
                        self.vms
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(spec.vm_id.clone(), ActiveHostedVm { child, vsock_link });
                        tracing::info!(vm_id = %spec.vm_id, ?shape, "claimed warm-pool standby VM");
                        return Ok(handle);
                    }
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %spec.vm_id,
                            error = %err,
                            "warm-pool standby activation failed; falling back to golden/cold boot"
                        );
                    }
                }
            }

            // Fast path 2: restore from a content-addressed pre-handover golden
            // snapshot (0 idle RAM, eliminates ~2.9s kernel+initrd boot). On
            // any error, fall back seamlessly to cold boot.
            if let Some(res) = self
                .try_restore_golden_snapshot(spec, &claim_uid, &daemon_token, &egress_token)
                .await
            {
                match res {
                    Ok(handle) => return Ok(handle),
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %spec.vm_id,
                            error = %err,
                            "golden snapshot restore failed; falling back to cold boot"
                        );
                    }
                }
            }
        }

        let engine_root = cold_boot_engine_root;
        self.prepare_engine_root(
            &engine_root,
            spec.uid_slot.uid,
            spec.uid_slot.gid,
            spec.resources.disk_gib,
        )?;

        let vm_spec = MetalHostedVmSpec {
            engine_root: engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid,
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
            daemon_token,
            egress_token,
        };
        let mut req_line = serde_json::to_string(&HostedSupervisorCommand::ColdBoot {
            config: self.config_for_supervisor().await,
            spec: vm_spec,
        })
        .map_err(|err| WorkerError::Vmm(format!("encode hosted supervisor request: {err}")))?;
        req_line.push('\n');

        let mut child = self.spawn_unprivileged_supervisor(spec.uid_slot.uid, spec.uid_slot.gid)?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(req_line.as_bytes())
                .await
                .map_err(|err| WorkerError::Vmm(format!("write hosted supervisor stdin: {err}")))?;
            stdin
                .shutdown()
                .await
                .map_err(|err| WorkerError::Vmm(format!("close hosted supervisor stdin: {err}")))?;
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Vmm("hosted supervisor stdout missing".into()))?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let read_res = reader.read_line(&mut line).await;
        let reply: HostedSupervisorReply = match read_res {
            Ok(0) => {
                let status = child.wait().await.ok();
                return Err(WorkerError::Vmm(format!(
                    "hosted supervisor for {} exited before ready (status: {status:?})",
                    spec.vm_id
                )));
            }
            Ok(_) => match serde_json::from_str(line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    stop_supervisor_child(child).await;
                    return Err(WorkerError::Vmm(format!(
                        "decode hosted supervisor reply for {}: {err}",
                        spec.vm_id
                    )));
                }
            },
            Err(err) => {
                stop_supervisor_child(child).await;
                return Err(WorkerError::Vmm(format!(
                    "read hosted supervisor reply for {}: {err}",
                    spec.vm_id
                )));
            }
        };

        let (pid, api_socket, vsock_socket) = match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
            } => (pid, api_socket, vsock_socket),
            HostedSupervisorReply::Standby { .. } | HostedSupervisorReply::Captured { .. } => {
                stop_supervisor_child(child).await;
                return Err(WorkerError::Vmm(format!(
                    "unexpected Standby/Captured reply during cold boot of {}",
                    spec.vm_id
                )));
            }
            HostedSupervisorReply::Error { message } => {
                let _ = child.wait().await;
                return Err(WorkerError::Vmm(format!(
                    "boot hosted guest {}: {message}",
                    spec.vm_id
                )));
            }
        };

        let vsock_link = spec.vm_state_dir.join("vsock.sock");
        let _ = fs::remove_file(&vsock_link);
        if let Err(err) = symlink(&vsock_socket, &vsock_link) {
            stop_supervisor_child(child).await;
            return Err(WorkerError::Vmm(format!(
                "symlink vsock socket {}: {err}",
                vsock_link.display()
            )));
        }

        let handle = VmmHandle { pid, api_socket };
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), engine_root);
        let mut guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(spec.vm_id.clone(), ActiveHostedVm { child, vsock_link });
        Ok(handle)
    }

    async fn pause(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_pause(&handle.api_socket).await
    }

    async fn resume(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_resume(&handle.api_socket).await
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_snapshot(
            &handle.api_socket,
            destination_dir,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        ch_api::vm_receive_migration(
            &handle.api_socket,
            receiver_url,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        let started = Instant::now();
        ch_api::vm_send_migration(
            &handle.api_socket,
            destination_url,
            false,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: elapsed_ms,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        let active = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        if let Some(active) = active {
            let _ = fs::remove_file(&active.vsock_link);
            // Preserve `<state_root>/r/<slot>` so a subsequent `start_vm`
            // resumes with the VM's persisted workspace state disk intact.
            stop_supervisor_child(active.child).await;
        }
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        let active = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let tracked_root = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        if let Some(active) = active {
            let _ = fs::remove_file(&active.vsock_link);
            stop_supervisor_child(active.child).await;
        }
        if let Some(engine_root) = tracked_root {
            let _ = fs::remove_dir_all(&engine_root);
        }
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(fs::metadata("/proc/self/pagemap").is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_warm_pool_shapes_accepts_valid_and_rejects_invalid_or_oversized() {
        assert!(parse_warm_pool_shapes("").unwrap().is_empty());
        let parsed = parse_warm_pool_shapes("2:1:1024:120, 1:2:8192:120").unwrap();
        assert_eq!(
            parsed,
            vec![
                WarmPoolTarget {
                    count: 2,
                    shape: WarmPoolShape {
                        vcpus: 1,
                        memory_mib: 1024,
                        disk_gib: 120,
                    },
                },
                WarmPoolTarget {
                    count: 1,
                    shape: WarmPoolShape {
                        vcpus: 2,
                        memory_mib: 8192,
                        disk_gib: 120,
                    },
                },
            ]
        );
        assert!(parse_warm_pool_shapes("0:1:1024:120").is_err());
        assert!(parse_warm_pool_shapes("1:0:1024:120").is_err());
        assert!(parse_warm_pool_shapes("1:1:256:120").is_err());
        assert!(parse_warm_pool_shapes("17:1:1024:120").is_err());
        assert!(parse_warm_pool_shapes("bad-format").is_err());
    }

    #[test]
    fn parse_bool_flag_accepts_truthy_and_rejects_falsy() {
        for truthy in ["1", "true", "TRUE", "yes", " Yes "] {
            assert!(parse_bool_flag(truthy), "{truthy:?} should be true");
        }
        for falsy in ["", "0", "false", "no", "maybe"] {
            assert!(!parse_bool_flag(falsy), "{falsy:?} should be false");
        }
    }

    #[test]
    fn golden_snapshot_state_deduplicates_in_flight_and_skips_ready() {
        let dir = tempfile::tempdir().unwrap();
        let state = GoldenSnapshotState::new(dir.path().join("golden"), 220_000);
        let shape = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let key = "a".repeat(64);
        assert!(state.enqueue_capture(shape, key.clone()));
        assert!(!state.enqueue_capture(shape, key.clone()));

        let ready_key = "b".repeat(64);
        let ready_dir = state.snapshot_dir(&ready_key);
        fs::create_dir_all(&ready_dir).unwrap();
        fs::write(ready_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        assert!(state.has_ready(&ready_key));
        assert!(!state.enqueue_capture(shape, ready_key));
    }

    #[tokio::test]
    async fn stop_then_start_cold_boot_skips_fast_paths_and_preserves_state_disk() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let runtime_root = dir.path().join("runtime");
        fs::create_dir_all(&runtime_root).unwrap();
        fs::write(runtime_root.join("artifacts.lock"), b"kernel=aaa\n").unwrap();
        fs::write(
            runtime_root.join("cw-runtime.lock.json"),
            b"{\"gen\":\"1\"}",
        )
        .unwrap();

        let config = MetalHostedGuestConfig {
            runtime_root,
            cw_binary: PathBuf::from("/opt/codewire/runtime/cw"),
            image_disk_dir: PathBuf::from("/image"),
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            image_disk_id: "img-test".to_owned(),
            image_disk_build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            platform_peers: vec![],
            binding_tls_roots_dir: PathBuf::from("/nonexistent/binding-roots"),
            hosted_env: BTreeMap::new(),
            pre_admitted_runtime: None,
        };
        let key = compute_golden_snapshot_key(&config, 1, 1024, 120).unwrap();
        let golden_dir = state_root.join("golden").join(&key);
        fs::create_dir_all(golden_dir.join("vmm")).unwrap();
        fs::create_dir_all(golden_dir.join("disks")).unwrap();
        fs::write(golden_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        fs::write(golden_dir.join("disks/state.raw"), b"empty-golden").unwrap();

        let backend = HostedGuestVmmBackend {
            state_root: state_root.clone(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            engine_roots: Mutex::new(HashMap::new()),
            warm_pool: None,
            golden_snapshots: Some(GoldenSnapshotState::new(state_root.join("golden"), 220_000)),
        };

        // Fresh VM on empty slot allows warm/golden fast paths.
        let (fresh_root, allow_fresh) = backend.resolve_cold_boot_target("vm-fresh", 0);
        assert!(allow_fresh);
        assert_eq!(fresh_root, state_root.join("r/0"));

        // Stopped VM with tracked warm-pool engine_root (`r/w7`) disables fast
        // paths and reuses its exact existing engine_root.
        let warm_root = state_root.join("r/w7");
        backend
            .engine_roots
            .lock()
            .unwrap()
            .insert("vm-stopped-warm".to_owned(), warm_root.clone());
        let (resumed_root, allow_warm_resume) =
            backend.resolve_cold_boot_target("vm-stopped-warm", 3);
        assert!(!allow_warm_resume);
        assert_eq!(resumed_root, warm_root);

        // Slot with an existing persisted `state.raw` disables fast paths and
        // `try_restore_golden_snapshot` refuses to overwrite or delete it.
        let slot_root = state_root.join("r/2");
        let state_disk =
            codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(&slot_root);
        fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
        let sentinel = b"persisted-tenant-state";
        fs::write(&state_disk, sentinel).unwrap();

        let (slot_resumed_root, allow_slot_resume) =
            backend.resolve_cold_boot_target("vm-stopped-slot", 2);
        assert!(!allow_slot_resume);
        assert_eq!(slot_resumed_root, slot_root);

        let spec = VmmLaunchSpec {
            vm_id: "vm-stopped-slot".to_owned(),
            vm_state_dir: dir.path().join("vm-state"),
            resources: crate::types::VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 120,
            },
            launch_mode: LaunchMode::ColdBoot,
            uid_slot: crate::uid_pool::UidSlot {
                slot_index: 2,
                uid: 200_002,
                gid: 200_002,
            },
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            disk_path: PathBuf::from("/opt/codewire/rootfs"),
            snapshot_dir: None,
            netns_path: None,
        };
        assert!(
            backend
                .try_restore_golden_snapshot(&spec, "uid", "daemon-tok", "egress-tok")
                .await
                .is_none(),
            "golden snapshot restore must be skipped when state.raw exists"
        );
        assert_eq!(fs::read(&state_disk).unwrap(), sentinel);
    }
}
