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

use std::collections::{BTreeMap, HashMap, VecDeque};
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
    MetalHostedGuestConfig, MetalHostedStandbySpec, MetalHostedVmSpec,
    activate_metal_hosted_standby, boot_metal_hosted_standby, boot_metal_hosted_vm,
    seed_empty_state_disk_from_template,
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

/// Maximum total standby VMs allowed per worker node.
const MAX_WARM_POOL_TOTAL: usize = 16;
/// Disjoint UID offset above `CW_METAL_UID_BASE` reserved for warm-pool standby slots.
const WARM_POOL_UID_OFFSET: u32 = 10_000;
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

struct ActiveHostedVm {
    child: Child,
    vsock_link: PathBuf,
}

/// [`VmmBackend`] booting full Codewire hosted guests (`cw-daemon` + `sshd` +
/// `cw-egress` broker) inside per-VM unprivileged supervisor subprocesses.
pub struct HostedGuestVmmBackend {
    state_root: PathBuf,
    config: MetalHostedGuestConfig,
    vms: Mutex<HashMapEntry>,
    /// Tracks each VM's short `<state_root>/r/<slot>` directory across
    /// `stop` -> `start` cycles so `destroy` always cleans it up with 0 leaks.
    engine_roots: Mutex<HashMap<String, PathBuf>>,
    warm_pool: Option<WarmPoolState>,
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
        };
        let warm_pool = match std::env::var(CW_METAL_WARM_POOL_SHAPES_ENV) {
            Ok(raw) if !raw.trim().is_empty() => {
                let targets = parse_warm_pool_shapes(raw.trim())?;
                if targets.is_empty() {
                    None
                } else {
                    let uid_base = std::env::var("CW_METAL_UID_BASE")
                        .ok()
                        .and_then(|v| v.trim().parse::<u32>().ok())
                        .unwrap_or(DEFAULT_UID_BASE)
                        .saturating_add(WARM_POOL_UID_OFFSET);
                    Some(WarmPoolState {
                        targets,
                        ready: Mutex::new(HashMap::new()),
                        refill_notify: Notify::new(),
                        uid_base,
                        next_seq: AtomicU64::new(0),
                    })
                }
            }
            _ => None,
        };
        Ok(Some(Self {
            state_root,
            config,
            vms: Mutex::new(HashMapEntry::new()),
            engine_roots: Mutex::new(HashMap::new()),
            warm_pool,
        }))
    }

    /// Start the background warm-pool refill task when `CW_METAL_WARM_POOL_SHAPES`
    /// is configured.
    pub fn start_warm_pool(self: &Arc<Self>) {
        let Some(pool) = &self.warm_pool else {
            return;
        };
        tracing::info!(
            shapes = ?pool.targets,
            "cw-metal-worker local systemd warm pool enabled"
        );
        let backend = Arc::clone(self);
        tokio::spawn(async move {
            backend.warm_pool_refill_loop().await;
        });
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

    fn prepare_engine_root(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
        disk_gib: u32,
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
            config: self.config.clone(),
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
            HostedSupervisorReply::Ready { .. } => {
                stop_supervisor_child(child).await;
                let _ = fs::remove_dir_all(&engine_root);
                Err(WorkerError::Vmm(
                    "unexpected Ready reply from standby supervisor".into(),
                ))
            }
        }
    }

    fn take_warm_standby(&self, shape: WarmPoolShape) -> Option<StandbySupervisor> {
        let pool = self.warm_pool.as_ref()?;
        let popped = {
            let mut guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get_mut(&shape).and_then(VecDeque::pop_front)
        };
        if popped.is_some() {
            pool.refill_notify.notify_one();
        }
        popped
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
            HostedSupervisorReply::Standby { .. } => {
                stop_supervisor_child(standby.child).await;
                let _ = fs::remove_dir_all(&standby.engine_root);
                Err(WorkerError::Vmm(format!(
                    "unexpected Standby reply activating {}",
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

        // Fast path: claim a pre-booted local systemd standby VM if one matches
        // this ColdBoot shape. On any activation failure, fall back seamlessly
        // to cold boot so a warm-pool hiccup never fails CreateEnvironment.
        if matches!(spec.launch_mode, LaunchMode::ColdBoot) {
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
                            "warm-pool standby activation failed; falling back to cold boot"
                        );
                    }
                }
            }
        }

        let engine_root = self.engine_root_for_slot(spec.uid_slot.slot_index);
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
            config: self.config.clone(),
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
            HostedSupervisorReply::Standby { .. } => {
                stop_supervisor_child(child).await;
                return Err(WorkerError::Vmm(format!(
                    "unexpected Standby reply during cold boot of {}",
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
}
