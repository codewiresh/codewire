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

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddrV4;
use std::os::unix::fs::{PermissionsExt as _, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use codewire_local_vmm::pod_runtime::metal_guest::{
    MetalHostedGuestConfig, MetalHostedVmSpec, boot_metal_hosted_vm,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::error::WorkerError;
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
#[serde(deny_unknown_fields)]
struct HostedSupervisorRequest {
    config: MetalHostedGuestConfig,
    spec: MetalHostedVmSpec,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum HostedSupervisorReply {
    Ready {
        pid: u32,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
    },
    Error {
        message: String,
    },
}

/// Entrypoint for the unprivileged per-VM hosted-guest supervisor child.
///
/// Reads a single JSON [`HostedSupervisorRequest`] from stdin (so tokens never
/// appear in argv or `/proc/<pid>/environ`), boots the hosted guest via
/// `boot_metal_hosted_vm`, writes one JSON [`HostedSupervisorReply`] line to
/// stdout, and keeps the VM + network worker alive until `SIGTERM`.
pub async fn run_hosted_supervisor_from_stdin() -> anyhow::Result<()> {
    let mut raw = Vec::new();
    tokio::io::stdin()
        .read_to_end(&mut raw)
        .await
        .context("read hosted supervisor request from stdin")?;
    let req: HostedSupervisorRequest =
        serde_json::from_slice(&raw).context("decode hosted supervisor request")?;

    let vm = match boot_metal_hosted_vm(&req.config, &req.spec).await {
        Ok(vm) => vm,
        Err(err) => {
            let reply = HostedSupervisorReply::Error {
                message: err.to_string(),
            };
            let line = serde_json::to_string(&reply)?;
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{line}");
            let _ = stdout.flush();
            return Err(anyhow!(err));
        }
    };

    let reply = HostedSupervisorReply::Ready {
        pid: vm.pid(),
        api_socket: vm.api_socket().to_path_buf(),
        vsock_socket: vm.vsock_socket().to_path_buf(),
    };
    let line = serde_json::to_string(&reply)?;
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{line}")?;
        stdout.flush()?;
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("install SIGTERM handler")?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("install SIGINT handler")?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    let _ = vm.stop().await;
    Ok(())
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
    engine_roots: Mutex<std::collections::HashMap<String, PathBuf>>,
}

type HashMapEntry = std::collections::HashMap<String, ActiveHostedVm>;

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
        Ok(Some(Self {
            state_root,
            config,
            vms: Mutex::new(HashMapEntry::new()),
            engine_roots: Mutex::new(std::collections::HashMap::new()),
        }))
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

        let engine_root = self.engine_root_for_slot(spec.uid_slot.slot_index);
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
        fs::create_dir_all(&engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        fs::set_permissions(&engine_root, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        chown(
            &engine_root,
            Some(spec.uid_slot.uid),
            Some(spec.uid_slot.gid),
        )
        .map_err(|err| {
            WorkerError::Vmm(format!(
                "chown hosted engine root {} to {}:{}: {err}",
                engine_root.display(),
                spec.uid_slot.uid,
                spec.uid_slot.gid
            ))
        })?;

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
        let req_bytes = serde_json::to_vec(&HostedSupervisorRequest {
            config: self.config.clone(),
            spec: vm_spec,
        })
        .map_err(|err| WorkerError::Vmm(format!("encode hosted supervisor request: {err}")))?;

        let exe = std::env::current_exe()
            .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
        let uid = spec.uid_slot.uid;
        let gid = spec.uid_slot.gid;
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

        let mut child = cmd
            .spawn()
            .map_err(|err| WorkerError::Vmm(format!("spawn hosted supervisor: {err}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&req_bytes)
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
