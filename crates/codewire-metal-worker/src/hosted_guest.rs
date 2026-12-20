//! Full Codewire hosted-guest [`VmmBackend`] for `cw-metal-worker` (#8109 Gate 1).
//!
//! Enabled when `CW_METAL_GUEST_RUNTIME_ROOT` is configured on a worker node.
//! Boots the production Codewire workspace guest (`cw-daemon` + `sshd` +
//! `cw-egress` broker) via `codewire_local_vmm::pod_runtime::metal_guest` and
//! exposes each VM's hybrid vsock socket at `<vm_state_dir>/vsock.sock` so
//! `GET /v1/vms/{vm_id}/connect/{daemon|ssh}` tunnels directly into the guest.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddrV4;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use codewire_local_vmm::pod_runtime::metal_guest::{
    MetalHostedGuestConfig, MetalHostedVm, MetalHostedVmSpec, boot_metal_hosted_vm,
};

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::error::WorkerError;
use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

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

struct ActiveHostedVm {
    vm: MetalHostedVm,
    engine_root: PathBuf,
    vsock_link: PathBuf,
}

/// [`VmmBackend`] booting full Codewire hosted guests (`cw-daemon` + `sshd` +
/// `cw-egress` broker) inside `cw-metal-worker`.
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "chmod hosted engine parent {}: {err}",
                        parent.display()
                    ))
                })?;
            }
        }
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
        let vm = boot_metal_hosted_vm(&self.config, &vm_spec)
            .await
            .map_err(|err| WorkerError::Vmm(format!("boot hosted guest {}: {err}", spec.vm_id)))?;

        let vsock_link = spec.vm_state_dir.join("vsock.sock");
        let _ = fs::remove_file(&vsock_link);
        if let Err(err) = symlink(vm.vsock_socket(), &vsock_link) {
            let _ = vm.stop().await;
            return Err(WorkerError::Vmm(format!(
                "symlink vsock socket {}: {err}",
                vsock_link.display()
            )));
        }

        let handle = VmmHandle {
            pid: vm.pid(),
            api_socket: vm.api_socket().to_path_buf(),
        };
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), engine_root.clone());
        let mut guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            spec.vm_id.clone(),
            ActiveHostedVm {
                vm,
                engine_root,
                vsock_link,
            },
        );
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
            // Preserve `active.engine_root` so a subsequent `start_vm` resumes
            // with the VM's persisted workspace state disk intact.
            active
                .vm
                .stop()
                .await
                .map_err(|err| WorkerError::Vmm(format!("stop hosted guest {vm_id}: {err}")))?;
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
            let _ = active.vm.stop().await;
            let _ = fs::remove_dir_all(&active.engine_root);
        } else if let Some(root) = tracked_root {
            let _ = fs::remove_dir_all(&root);
        }
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(Path::new("/proc/self/pagemap").exists())
    }
}
