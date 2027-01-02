//! Hosted Codewire guest boot helper for `cw-metal-worker` (#8109 Gate 1).
//!
//! Reuses `cw __pod-runtime`'s exact `CloudHypervisorRunner`, published
//! workspace image disk admission, `SetupPack`, `HostedControl` handover, and
//! `cw-egress` broker network worker so `metal-v2` VMs boot the identical
//! production guest (`cw-daemon` + `sshd` + `cwegress0` broker) without
//! duplicating guest-boot or confinement logic.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_DAEMON_GUEST_PORT, HostedSettings, HostedTokens, HostedWorkspaceInit,
    SignedInlineBinding, TokensAck,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::{
    BOOT_TIMEOUT, EgressMode, POD_VM_ID, PodImageSource, PodPaths, PodRuntimeError, PodSettings,
    VmState, admit_published_image, baked_catalog, boot_request, egress_signal, ensure_private_dir,
    guest_log, hibernate, hosted, oci_pull,
};
use crate::image_disk::{CustomImageDiskRecord, admit_custom};
use crate::runner::{
    CheckpointImageDisk, ExitClass, OciPullRequest, RestoreBoot, RunningVm, WarmOciPullVm,
};
pub use crate::runner::{
    GOLDEN_PULL_MANIFEST_FILE, GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION, GoldenPullVmManifest,
    SealedGoldenPullHandle, verify_sealed_golden_pull_handle,
};
use crate::state::{CHECKPOINT_IN, CHECKPOINT_VMM_FILES, CHECKPOINT_VMM_OPTIONAL_FILES};
use crate::{CloudHypervisorRunner, RunnerConfig};

#[path = "metal_guest/confidential.rs"]
mod confidential;
#[path = "metal_guest/seal.rs"]
mod seal;
#[path = "metal_guest/sleep.rs"]
mod sleep;

pub use confidential::{
    CONFIDENTIAL_WORKSPACE_DISK_FILENAME, MetalHostedConfidentialSpec, MetalHostedConfidentialVm,
    boot_metal_hosted_confidential_vm, build_confidential_hosted_settings,
    build_confidential_platform_peers, ensure_confidential_workspace_disk,
    extract_kbs_peer_from_init_data, validate_init_data_bytes,
};
pub use seal::{
    SealedFileIdentity, SealedGoldenSnapshotHandle, verify_sealed_golden_snapshot_bundle,
    verify_sealed_golden_snapshot_handle,
};
pub use sleep::{MetalRecordSink, compute_metal_runtime_digest, default_record_sink};

/// Static node-level configuration for booting full Codewire hosted guests on
/// a `cw-metal-worker` node.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetalHostedGuestConfig {
    /// Root containing `artifacts/`, `artifacts.lock`, and `cw-runtime.lock.json`
    /// (typically `/opt/codewire/runtime`).
    pub runtime_root: PathBuf,
    /// Path to the `cw` binary used to spawn the per-VM `__network-worker`
    /// broker process (typically `/opt/codewire/runtime/cw`).
    pub cw_binary: PathBuf,
    /// Directory containing the read-only published workspace image disk
    /// (typically `/image`).
    pub image_disk_dir: PathBuf,
    /// Canonical workspace image reference matching the published image disk.
    pub workspace_image: String,
    /// `CODEWIRE_IMAGE_DISK_ID` of the staged published workspace image disk.
    pub image_disk_id: String,
    /// `CODEWIRE_IMAGE_DISK_BUILD_ID` of the staged published workspace image disk.
    pub image_disk_build_id: String,
    /// Platform peer `IPv4:port` endpoints opened through the host network worker
    /// (`cw-egress`, workspace binding, API, mesh, DERP).
    pub platform_peers: Vec<SocketAddrV4>,
    /// Directory containing internal TLS roots mounted for workspace binding
    /// (typically `/etc/codewire/binding-roots`).
    pub binding_tls_roots_dir: PathBuf,
    /// Shared non-secret `CODEWIRE_*` environment variables passed to the guest
    /// daemon (e.g. `CODEWIRE_WORKSPACE_BINDING_URL`, `CODEWIRE_EGRESS_STREAM_ADDR`,
    /// `CODEWIRE_WORKSPACE_BINDING_ADDR`, `CODEWIRE_API_ADDR`, `CODEWIRE_CLUSTER_DNS_IP`).
    pub hosted_env: BTreeMap<String, String>,
    /// Optional literal `IPv4:port` of the in-cluster pull-through OCI mirror
    /// (e.g. `10.44.0.50:5000`), used strictly by the isolated Phase 1 OCI
    /// pull VM for unauthenticated public-registry pulls and never passed to
    /// Phase 2 workspace daemons (`HostedSettings.environment`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_mirror_addr: Option<String>,
    /// Optional runtime artifacts + `cw-runtime` disk already admitted by the
    /// trusted parent `cw-metal-worker` daemon at startup (#8109). The child
    /// supervisor still verifies every entry against on-disk `artifacts.lock`
    /// and `cw-runtime.lock.json` and calls `revalidate()` /
    /// `revalidate_attachment()` (`FileIdentity + (ctime, mtime)` with full
    /// SHA-256 fallback) before launching Cloud Hypervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_admitted_runtime: Option<PreAdmittedMetalRuntime>,
    /// Optional 64-hex-char Ed25519 public verifying key for signed inline
    /// workspace bindings (`CODEWIRE_INLINE_BINDING_PUBKEY`, #8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_binding_pubkey: Option<String>,
    /// Optional per-VM virtio-blk rate limiter overriding the 600 MiB/s
    /// `metal-v2` default (#8109 Lever L2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_rate_limiter: Option<crate::cloud_hypervisor::DiskRateLimiter>,
    /// Optional host persistent-volumes directory (`<state_root>/volumes`,
    /// mode `0711`) pre-allowed via Cloud Hypervisor `--landlock-rules` for
    /// warm `vm.add-disk` hotplug on non-confidential `metal-v2` VMs (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotplug_volumes_dir: Option<PathBuf>,
    /// When `true`, `cw-metal-worker` terminates the workspace tailnet on the
    /// host side over a per-VM exclusively bound UDP socket and injects
    /// `CODEWIRE_TAILNET_HOST_TERMINATED=true` so the guest daemon skips
    /// starting a competing in-guest tailnet peer. Always stripped for
    /// confidential SEV-SNP guests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_tailnet_enabled: bool,
    /// When `true`, select the optional staged `wirevm` VMM binary from
    /// `artifacts.lock` instead of `cloud-hypervisor`. Fails closed when
    /// `wirevm` is not staged. Always `false` for confidential SEV-SNP guests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_wirevm: bool,
}

/// Parent-admitted immutable runtime artifacts and `cw-runtime` catalog disk
/// passed over the private stdin pipe from `cw-metal-worker` to each short-lived
/// unprivileged supervisor child, avoiding ~575ms of redundant 160 MiB SHA-256
/// re-hashing per VM launch while preserving full `PrivateRoot` + `FileIdentity`
/// + `(ctime, mtime)` revalidation on every launch (#8109).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreAdmittedMetalRuntime {
    pub artifacts: crate::artifact::AdmittedArtifacts,
    pub cw_runtime_root: PathBuf,
    pub cw_runtime_disk: crate::cw_runtime::AdmittedCwRuntimeDisk,
    pub cw_runtime_timestamps: ((i64, i64), (i64, i64)),
    /// Pre-verified `(device, inode, size, ctime, mtime, sha256)` stamps for
    /// immutable executables (`cw`, `cloud-hypervisor`) so per-VM
    /// `LiveProcess::capture_child` verifies metadata on `/proc/<pid>/exe`
    /// instead of re-hashing the 168 MiB `cw` binary twice per VM launch (#8109).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable_digests: Vec<crate::host::process::ExecutableDigestStamp>,
    /// Pre-extracted uncompressed x86_64 PVH ELF64 `vmlinux` cached once in the
    /// parent `cw-metal-worker` daemon so non-confidential cold boots bypass
    /// `bzImage` GZIP decompression without per-VM extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pvh_kernel_path: Option<PathBuf>,
}

/// Admit the immutable runtime artifacts (`artifacts.lock`), baked
/// `cw-runtime` catalog (`cw-runtime.lock.json`), and `cw_binary` executable
/// digest once in the parent `cw-metal-worker` daemon so per-VM supervisor
/// children can revalidate via `FileIdentity + (ctime, mtime)` instead of
/// re-hashing ~500 MiB per launch.
pub async fn pre_admit_metal_hosted_runtime(
    runtime_root: &Path,
    cw_binary: &Path,
) -> Result<PreAdmittedMetalRuntime, PodRuntimeError> {
    pre_admit_metal_hosted_runtime_with_pvh_cache(runtime_root, cw_binary, None).await
}

/// Same as [`pre_admit_metal_hosted_runtime`], plus one-time extraction of an
/// uncompressed x86_64 PVH ELF64 `vmlinux` into `pvh_cache_dir` (mode `0755`
/// dir / `0444` file so unprivileged per-VM supervisors can read it).
pub async fn pre_admit_metal_hosted_runtime_with_pvh_cache(
    runtime_root: &Path,
    cw_binary: &Path,
    pvh_cache_dir: Option<&Path>,
) -> Result<PreAdmittedMetalRuntime, PodRuntimeError> {
    let artifact_root = runtime_root.join("artifacts");
    let artifact_lock_path = runtime_root.join("artifacts.lock");
    let cw_runtime_lock = runtime_root.join("cw-runtime.lock.json");

    let artifact_lock = crate::artifact::ArtifactLock::read(&artifact_lock_path)
        .map_err(crate::RunnerError::from)?;

    let artifacts_fut = async {
        artifact_lock
            .admit(&artifact_root)
            .await
            .map_err(|e| PodRuntimeError::from(crate::RunnerError::from(e)))
    };
    let runtime_root_for_task = runtime_root.to_path_buf();
    let cw_runtime_fut = async move {
        tokio::task::spawn_blocking(move || {
            baked_catalog::resolve_cw_runtime_admitted(
                &runtime_root_for_task,
                &cw_runtime_lock,
                None,
            )
        })
        .await
        .map_err(|err| {
            PodRuntimeError::from(std::io::Error::other(format!(
                "cw-runtime pre-admission task failed: {err}"
            )))
        })?
    };
    let cw_bin_for_task = cw_binary.to_path_buf();
    let cw_bin_fut = async move {
        tokio::task::spawn_blocking(move || {
            crate::host::process::hash_executable_path(&cw_bin_for_task)
                .map_err(|e| PodRuntimeError::from(crate::RunnerError::from(e)))
        })
        .await
        .map_err(|err| {
            PodRuntimeError::from(std::io::Error::other(format!(
                "cw binary pre-hash task failed: {err}"
            )))
        })?
    };

    let (artifacts, (cw_runtime_root, cw_runtime_disk), cw_bin_stamp) =
        tokio::try_join!(artifacts_fut, cw_runtime_fut, cw_bin_fut)?;
    let ch_stamp = crate::host::process::hash_executable_path(artifacts.cloud_hypervisor.path())
        .map_err(crate::RunnerError::from)?;
    let mut executable_digests = vec![cw_bin_stamp, ch_stamp];
    if let Some(wirevm) = &artifacts.wirevm {
        let wirevm_stamp = crate::host::process::hash_executable_path(wirevm.path())
            .map_err(crate::RunnerError::from)?;
        executable_digests.push(wirevm_stamp);
    }
    let cw_runtime_timestamps = cw_runtime_disk.admitted_timestamps.ok_or_else(|| {
        PodRuntimeError::from(std::io::Error::other(
            "pre-admitted cw-runtime disk missing verified timestamps",
        ))
    })?;
    #[cfg(target_arch = "x86_64")]
    let pvh_kernel_path = if let Some(cache_dir) = pvh_cache_dir {
        let bz_path = artifacts.kernel.path().to_owned();
        let bz_sha = artifacts.kernel.sha256().to_owned();
        let cache_dir = cache_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            crate::pvh_vmlinux::ensure_cached_pvh_vmlinux(
                &bz_path,
                Some(&bz_sha),
                &cache_dir,
                0o755,
                0o444,
            )
            .ok()
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    #[cfg(not(target_arch = "x86_64"))]
    let pvh_kernel_path = {
        let _ = pvh_cache_dir;
        None
    };
    Ok(PreAdmittedMetalRuntime {
        artifacts,
        cw_runtime_root,
        cw_runtime_disk,
        cw_runtime_timestamps,
        executable_digests,
        pvh_kernel_path,
    })
}

/// Sealed custom OCI image disk mounted into a `metal-v2` VM instead of the
/// node's baked default `systemd` workspace image (#8109).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetalCustomOciImage {
    /// Normalized OCI image reference (e.g. `docker.io/library/ubuntu:24.04`).
    pub image_ref: String,
    /// Per-VM directory holding sealed `0400` `image.raw` and host-owned `record.json`.
    pub image_disk_dir: PathBuf,
    /// Optional ordered (`<= 8`) sealed read-only `.erofs` layer disks in the
    /// host content-addressed layer cache (`CWLAYER0..CWLAYER7`, Wave 1B 3b).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erofs_layer_disks: Vec<PathBuf>,
}

/// Inputs for running an isolated Phase 1 arbitrary-OCI pull+unpack VM on a
/// `cw-metal-worker` node (#8109).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetalOciPullSpec {
    pub engine_root: PathBuf,
    pub image_reference: String,
    pub pod_uid: uuid::Uuid,
    pub egress_token: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub target_directory: PathBuf,
    /// When `true`, Phase-1 converts OCI layers into per-layer `.erofs` blobs
    /// inside KVM and streams cache-miss blobs to the host (`For #8109`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erofs_enabled: bool,
    /// 64-hex EROFS layer keys already sealed in the host layer cache.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erofs_cached_layers: Vec<String>,
    /// Optional host-precomputed allowlist of 64-hex EROFS layer keys that
    /// Phase-1 is permitted to upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_allowed_upload_keys: Option<Vec<String>>,
}

/// Inputs for pre-booting a zero-secret, single-use Phase 1 OCI pull VM parked
/// with a pre-assigned sparse staging `image.raw` disk.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetalWarmOciPullSpec {
    pub engine_root: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u32,
}

/// Handle to a pre-booted, zero-secret Phase 1 OCI pull VM awaiting one
/// [`execute_metal_oci_pull_on_warm_vm`] call.
pub struct MetalWarmOciPullVm {
    vm: WarmOciPullVm,
    cw_runtime_catalog_generation: String,
}

impl MetalWarmOciPullVm {
    pub fn pid(&self) -> u32 {
        self.vm.pid()
    }

    pub fn is_alive(&mut self) -> bool {
        self.vm.is_alive()
    }

    /// Wait until the parked Cloud Hypervisor process exits unexpectedly.
    pub async fn wait_exited(&mut self) {
        self.vm.wait_exited().await;
    }

    pub async fn stop(self) {
        self.vm.stop().await;
    }
}

/// Shape inputs for booting an unclaimed standby VM (zero tenant identity or
/// tokens) prior to [`activate_metal_hosted_standby`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetalHostedStandbySpec {
    /// Short per-VM engine root (kept short so `<engine_root>/vms/<uuid>/vsock.sock`
    /// stays well below Linux's 108-byte `sun_path` limit).
    pub engine_root: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    /// Optional sealed custom OCI image disk; when `None`, boots the baked
    /// `systemd` workspace image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_image: Option<MetalCustomOciImage>,
    /// Optional fresh random claim UID used to pre-boot `systemd` + unbound
    /// zero-secret `cw-daemon` inside a warm standby or post-systemd golden
    /// snapshot before tenant claim (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_claim_uid: Option<String>,
    /// Optional local `dm-thin` raw block device path (`/dev/<vg>/<lv>`)
    /// attached directly with `direct=on,sparse=on`
    /// instead of file-backed `state.raw` (#8109 Lever L2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_block_device: Option<PathBuf>,
    /// When `true`, enable opt-in nested KVM (`--cpus ...,nested=on` and
    /// `codewire.nested_kvm=1` on the guest kernel command line). Always
    /// `false` for default warm-pool standbys and golden snapshots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_kvm: bool,
    /// Optional persistent volume disks attached as extra `virtio-blk` devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_volumes: Vec<crate::cloud_hypervisor::ExtraVolumeDisk>,
}

/// Per-VM launch inputs passed by `cw-metal-worker` to boot one hosted guest.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetalHostedVmSpec {
    /// Short per-VM engine root (kept short so `<engine_root>/vms/<uuid>/vsock.sock`
    /// stays well below Linux's 108-byte `sun_path` limit).
    pub engine_root: PathBuf,
    pub vm_id: String,
    pub claim_uid: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub daemon_token: String,
    pub egress_token: String,
    /// Optional sealed custom OCI image disk; when `None`, boots the baked
    /// `systemd` workspace image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_image: Option<MetalCustomOciImage>,
    /// Optional hibernate restore generation requested by orchestration on
    /// `start_vm` after a hibernated stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_generation: Option<u64>,
    /// Optional control-plane signed inline workspace binding carried over
    /// `HostedMessage::Tokens` (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_binding: Option<SignedInlineBinding>,
    /// Optional local `dm-thin` raw block device path (`/dev/<vg>/<lv>`)
    /// attached directly with `direct=on,sparse=on`
    /// instead of file-backed `state.raw` (#8109 Lever L2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_block_device: Option<PathBuf>,
    /// When `true`, enable opt-in nested KVM (`--cpus ...,nested=on` and
    /// `codewire.nested_kvm=1` on the guest kernel command line).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_kvm: bool,
    /// Optional persistent volume disks attached as extra `virtio-blk` devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_volumes: Vec<crate::cloud_hypervisor::ExtraVolumeDisk>,
    /// True only when host-side `PUT /api/v1/vm.resize-disk` already expanded
    /// the standby's `cw-state` disk prior to `Activate`, allowing guest PID 1
    /// to run inline `EXT4_IOC_RESIZE_FS` without stalling on an unresized disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_resized_state_disk: bool,
}

/// Pre-booted standby VM waiting at the vsock hosted-control gate with full
/// `HostedWorkspaceInit::Systemd` and zero tenant identity, org, env, or tokens.
pub struct MetalHostedStandbyVm {
    running: RunningVm,
    log_forwarder: guest_log::GuestLogForwarder,
    /// When `Some`, `HostedSettings` with `preboot_without_tokens = true` and
    /// `CODEWIRE_POD_UID = uid` were already delivered and `systemd` + unbound
    /// `cw-daemon` booted to `DaemonStarted` with zero tokens on disk.
    prebooted_claim_uid: Option<String>,
    /// True when the admitted guest initramfs PID 1 embeds
    /// `INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER`, allowing
    /// `activate_metal_hosted_standby_with_records` to carry
    /// `HostedTokens::target_state_disk_bytes` so guest PID 1 runs
    /// `EXT4_IOC_RESIZE_FS` concurrently with inline workspace binding without
    /// hitting `HostedTokens` `deny_unknown_fields` on older initramfs images.
    supports_inline_state_disk_resize: bool,
    boot: sleep::MetalVmBootContext,
}

impl MetalHostedStandbyVm {
    pub fn pid(&self) -> u32 {
        self.running.process_identity().pid
    }

    pub fn api_socket(&self) -> &Path {
        &self.running.paths().api_socket
    }

    pub fn is_prebooted(&self) -> bool {
        self.prebooted_claim_uid.is_some()
    }

    pub async fn stop(mut self) -> Result<(), PodRuntimeError> {
        self.log_forwarder.abort();
        // Pre-handover standbys have no tenant workload or daemon listening
        // for graceful gRPC poweroff, so discard immediately instead of
        // waiting on `GUEST_POWEROFF_TIMEOUT`.
        let _ = if self.prebooted_claim_uid.is_some() {
            self.running.stop().await?
        } else {
            self.running.stop_discarding_guest_state().await?
        };
        Ok(())
    }
}

/// Event-driven wakeup emitted by [`MetalHostedVm::wait_exit_or_hibernate_arm`].
#[derive(Debug, PartialEq, Eq)]
pub enum MetalHostedVmEvent {
    HibernateArmed,
    Exited(ExitClass),
}

/// Live hosted guest VM managed by `cw-metal-worker`.
pub struct MetalHostedVm {
    running: RunningVm,
    guest_log_task: Option<tokio::task::JoinHandle<()>>,
    sleep: sleep::MetalSleepControl,
    refusals: Mutex<egress_signal::RefusalSignal>,
    tokens_ack: TokensAck,
}

impl MetalHostedVm {
    pub fn pid(&self) -> u32 {
        self.running.process_identity().pid
    }

    pub fn api_socket(&self) -> &std::path::Path {
        &self.running.paths().api_socket
    }

    pub fn vsock_socket(&self) -> &std::path::Path {
        &self.running.paths().vsock_socket
    }

    pub fn tokens_ack(&self) -> &TokensAck {
        &self.tokens_ack
    }

    /// Wakes a paused VM (resumes Cloud Hypervisor + thaws guest `/workload`).
    pub async fn wake(&self) -> Result<(), PodRuntimeError> {
        self.sleep.wake().await
    }

    /// Updates the VM's recorded vCPU and memory shape after an in-place
    /// `PUT /api/v1/vm.resize` hotplug so subsequent live checkpoints and
    /// hibernations record the active topology instead of the boot shape (#9041).
    pub fn update_live_resources(&mut self, vcpus: Option<u32>, memory_mib: Option<u32>) {
        let (cur_vcpus, cur_memory_mib) = self.sleep.current_live_resources();
        let next_vcpus = vcpus
            .map(|v| u8::try_from(v.clamp(1, 64)).unwrap_or(1))
            .unwrap_or(cur_vcpus);
        let next_memory_mib = memory_mib.map(|m| m.max(512)).unwrap_or(cur_memory_mib);
        self.running
            .update_live_resources(next_vcpus, next_memory_mib);
        self.sleep
            .update_live_resources(Some(next_vcpus), Some(next_memory_mib));
    }

    /// Cleanly syncs and unmounts all persistent volumes inside the guest
    /// before VMM teardown so immediate reattach never races on ext4 state.
    pub async fn detach_volumes(&self) -> Result<(), PodRuntimeError> {
        hosted::detach_volumes(&self.running, Vec::new()).await
    }

    /// Runs a bounded `syncfs` + `FITRIM` pass inside the guest so freed
    /// workspace blocks are punched out of sparse raw disks before snapshot
    /// capture or direct suspend (#9045).
    pub async fn trim_filesystems(
        &self,
        budget: std::time::Duration,
    ) -> Result<(), PodRuntimeError> {
        hosted::trim_filesystems(&self.running, budget).await
    }

    /// Expands the guest `/state` (`CWSTATE1`) ext4 filesystem online after
    /// host-side Cloud Hypervisor `PUT /api/v1/vm.resize-disk` (#9109).
    pub async fn resize_state_filesystem(&self, target_bytes: u64) -> Result<(), PodRuntimeError> {
        hosted::resize_state_filesystem(&self.running, target_bytes).await
    }

    /// Whether the guest daemon has armed hibernate-on-stop.
    pub fn is_hibernate_armed(&self) -> bool {
        self.sleep.is_hibernate_armed()
    }

    /// Resolves immediately once the guest daemon arms hibernate-on-stop.
    pub async fn wait_for_hibernate_arm(&self) {
        self.sleep.wait_for_hibernate_arm().await;
    }

    /// Emits a periodic `vm-pause-state` line and any due `egress-refusal`
    /// lines when their intervals have elapsed.
    pub async fn write_state_when_due(&self) {
        self.sleep.write_state_when_due().await;
        self.write_refusals_when_due();
    }

    /// Emits structured `standard runtime: egress-refusal` lines for any
    /// `__network-worker` or broker refusals whose totals grew since the last
    /// interval.
    pub fn write_refusals_when_due(&self) {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_when_due(&self.running);
    }

    /// Non-blocking check for VM exit.
    pub fn try_exit(&mut self) -> Result<ExitClass, PodRuntimeError> {
        Ok(self.running.try_exit()?)
    }

    /// Event-driven, cancel-safe wait for either VM/helper process exit or
    /// guest hibernate arming (when `watch_hibernate` is `true`).
    pub async fn wait_exit_or_hibernate_arm(
        &mut self,
        watch_hibernate: bool,
    ) -> Result<MetalHostedVmEvent, PodRuntimeError> {
        if watch_hibernate && self.sleep.is_hibernate_armed() {
            return Ok(MetalHostedVmEvent::HibernateArmed);
        }
        let running = &mut self.running;
        let sleep = &self.sleep;
        tokio::select! {
            _ = sleep.wait_for_hibernate_arm(), if watch_hibernate => {
                Ok(MetalHostedVmEvent::HibernateArmed)
            }
            res = running.wait_exit() => Ok(MetalHostedVmEvent::Exited(res?)),
        }
    }

    /// Gracefully stop (or hibernate if armed) the hosted guest VM and its
    /// network worker, preserving its on-disk workspace state for a subsequent
    /// start/resume.
    pub async fn stop(mut self) -> Result<(), PodRuntimeError> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .flush(&self.running);
        if let Some(task) = self.guest_log_task.take() {
            task.abort();
        }
        self.sleep.stop_or_hibernate(&mut self.running).await
    }
}

/// Boot an unclaimed standby VM (`prepare_hosted` + `runner.start` with full
/// `HostedWorkspaceInit::Systemd`) and stop at the vsock `hosted::hand_over`
/// gate with zero tenant state.
pub async fn boot_metal_hosted_standby(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
) -> Result<MetalHostedStandbyVm, PodRuntimeError> {
    let (runner, mut standby) = boot_standby_with_runner(cfg, spec).await?;
    standby.boot.runner = Some(runner);
    Ok(standby)
}

/// Initialize `CloudHypervisorRunner` (artifact admission) and admit the
/// `cw-runtime` catalog disk (`runtime.raw` SHA-256).
///
/// When `pre_admitted` is supplied by the parent `cw-metal-worker` daemon and
/// matches the on-disk `artifacts.lock` + `cw-runtime.lock.json`, revalidates
/// every artifact beneath `PrivateRoot` via `FileIdentity + (ctime, mtime)`
/// (~1ms, with full SHA-256 fallback on any metadata change) instead of
/// re-hashing ~160 MiB per short-lived supervisor spawn (#8109).
async fn init_metal_hosted_runner(
    engine_root: &Path,
    paths: &PodPaths,
    pre_admitted: Option<&PreAdmittedMetalRuntime>,
    use_wirevm: bool,
) -> Result<(CloudHypervisorRunner, String), PodRuntimeError> {
    let pre_cw_disk = pre_admitted.map(|pre| {
        let mut disk = pre.cw_runtime_disk.clone();
        disk.admitted_timestamps = Some(pre.cw_runtime_timestamps);
        disk
    });
    let (cw_runtime_root, admitted_cw_runtime) = baked_catalog::resolve_cw_runtime_admitted(
        engine_root,
        &paths.cw_runtime_lock,
        pre_cw_disk.as_ref(),
    )?;
    let catalog = admitted_cw_runtime.generation.clone();
    if let Some(pre) = pre_admitted {
        let artifact_lock = crate::artifact::ArtifactLock::read(&paths.artifact_lock)
            .map_err(crate::RunnerError::from)?;
        if pre
            .artifacts
            .matches_lock(&paths.artifact_root, &artifact_lock)
            && pre.cw_runtime_root == cw_runtime_root
            && pre.cw_runtime_disk.generation == catalog
        {
            pre.artifacts
                .revalidate()
                .map_err(crate::RunnerError::from)?;
            for stamp in &pre.executable_digests {
                crate::host::process::seed_executable_digest_cache(stamp);
            }
            let selected_artifacts = if use_wirevm {
                pre.artifacts
                    .with_wirevm_selected()
                    .map_err(crate::RunnerError::from)?
            } else {
                pre.artifacts.clone()
            };
            let runner = CloudHypervisorRunner::from_admitted(
                engine_root.to_path_buf(),
                selected_artifacts,
            )?
            .with_cw_runtime_root(cw_runtime_root)?
            .with_admitted_cw_runtime_disk(admitted_cw_runtime)
            .with_isolate_vmm_netns(true)
            .with_vmm_netns_launcher(crate::runner::process_vmm_netns_launcher())
            .with_live_resize_headroom(true)
            .with_disk_rate_limiter(Some(
                crate::cloud_hypervisor::DiskRateLimiter::metal_default(),
            ))
            .with_pvh_kernel_path(pre.pvh_kernel_path.clone());
            return Ok((runner, catalog));
        }
    }
    let runner = if use_wirevm {
        let artifact_lock = crate::artifact::ArtifactLock::read(&paths.artifact_lock)
            .map_err(crate::RunnerError::from)?;
        let admitted = artifact_lock
            .admit(&paths.artifact_root)
            .await
            .map_err(crate::RunnerError::from)?;
        let selected = admitted
            .with_wirevm_selected()
            .map_err(crate::RunnerError::from)?;
        CloudHypervisorRunner::from_admitted(engine_root.to_path_buf(), selected)?
    } else {
        CloudHypervisorRunner::new(RunnerConfig {
            state_root: engine_root.to_path_buf(),
            artifact_root: paths.artifact_root.clone(),
            artifact_lock: paths.artifact_lock.clone(),
        })
        .await?
    }
    .with_cw_runtime_root(cw_runtime_root)?
    .with_admitted_cw_runtime_disk(admitted_cw_runtime)
    .with_isolate_vmm_netns(true)
    .with_vmm_netns_launcher(crate::runner::process_vmm_netns_launcher())
    .with_live_resize_headroom(true)
    .with_disk_rate_limiter(Some(
        crate::cloud_hypervisor::DiskRateLimiter::metal_default(),
    ));
    Ok((runner, catalog))
}

struct StartedMetalVm {
    runner: CloudHypervisorRunner,
    running: RunningVm,
    log_forwarder: guest_log::GuestLogForwarder,
    boot: sleep::MetalVmBootContext,
    runner_init_ms: u128,
    prepare_ms: u128,
    prepare_timings: crate::runner::PrepareTimings,
    start_ms: u128,
}

async fn start_metal_hosted_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
) -> Result<StartedMetalVm, PodRuntimeError> {
    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let t_runner_init = Instant::now();
    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let state_disk_path = engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("disks")
        .join("state.raw");
    let use_direct_io = spec.workspace_block_device.is_some()
        || crate::fs_clone::state_disk_or_dir_supports_direct_io(&state_disk_path, &engine_root);
    let hotplug_volumes_dir =
        validate_vm_hotplug_volumes_dir(&engine_root, cfg.hotplug_volumes_dir.as_deref())?;
    let runner = runner
        .with_state_disk_direct(use_direct_io)
        .with_state_disk_io_uring(use_direct_io)
        .with_disk_rate_limiter(Some(
            cfg.disk_rate_limiter
                .unwrap_or_else(crate::cloud_hypervisor::DiskRateLimiter::metal_default),
        ))
        .with_hotplug_volumes_dir(hotplug_volumes_dir);
    let runner_init_ms = t_runner_init.elapsed().as_millis();

    let disk_bytes = u64::from(spec.disk_gib.max(2)) * 1024 * 1024 * 1024;
    let state_exists = match &spec.workspace_block_device {
        Some(block_dev) => crate::state::StateDiskIdentity::capture_block_device(block_dev).is_ok(),
        None => engine_root
            .join("vms")
            .join(POD_VM_ID.to_string())
            .join("disks")
            .join("state.raw")
            .exists(),
    };
    let (workspace_image, image_source, workspace_init) = match &spec.custom_image {
        Some(custom) => (
            custom.image_ref.clone(),
            PodImageSource::OciPull,
            HostedWorkspaceInit::Auto,
        ),
        None => (
            cfg.workspace_image.clone(),
            PodImageSource::ImageDisk {
                image_disk_id: cfg.image_disk_id.clone(),
                build_id: cfg.image_disk_build_id.clone(),
            },
            HostedWorkspaceInit::Systemd,
        ),
    };
    let settings = PodSettings {
        vcpus: u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(1),
        memory_mib: spec.memory_mib.max(512),
        state_disk_bytes: disk_bytes,
        root_disk_bytes: super::settings::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
        workspace_image,
        image_source,
        platform_peers: cfg.platform_peers.clone(),
        udp_peers: Vec::new(),
        vm_state: if state_exists {
            VmState::Existing
        } else {
            VmState::New
        },
        egress_mode: EgressMode::Broker,
        workspace_init,
        restore_generation: None,
        runtime_image_digest: None,
        oci_pull_only: false,
        workspace_block_device: spec.workspace_block_device.clone(),
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };

    let image = match &spec.custom_image {
        Some(custom) => {
            let disk = admit_custom(&custom.image_disk_dir, None)?;
            oci_pull::admit_custom_image(&settings, disk)?
        }
        None => admit_published_image(
            &settings,
            &paths,
            &cfg.image_disk_id,
            &cfg.image_disk_build_id,
        )?,
    };

    #[cfg(target_os = "linux")]
    if state_exists && spec.workspace_block_device.is_none() {
        runner
            .grow_hosted_disks(POD_VM_ID, settings.unified_disk_bytes(), None, None)
            .await?;
    }

    let mut request = boot_request(
        &settings,
        &paths,
        &engine_root,
        &image,
        catalog,
        None,
        false,
    )?;
    request.nested_kvm = spec.nested_kvm;
    request.extra_volumes = spec.extra_volumes.clone();
    if let Some(custom) = &spec.custom_image {
        request.erofs_layer_disks = custom.erofs_layer_disks.clone();
    }

    let t_prepare = Instant::now();
    let prepared = runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await?;
    let prepare_ms = t_prepare.elapsed().as_millis();
    let prepare_timings = prepared.prepare_timings();
    let log_forwarder = guest_log::forward_to(&prepared.paths().vsock_socket, tokio::io::stderr())?;
    let t_start = Instant::now();
    let running = match runner.start(prepared).await {
        Ok(running) => running,
        Err(error) => {
            log_forwarder.abort();
            return Err(error.into());
        }
    };
    let start_ms = t_start.elapsed().as_millis();

    Ok(StartedMetalVm {
        runner,
        running,
        log_forwarder,
        boot: sleep::MetalVmBootContext {
            runner: None,
            engine_root,
            settings,
            image,
            runtime_root: cfg.runtime_root.clone(),
        },
        runner_init_ms,
        prepare_ms,
        prepare_timings,
        start_ms,
    })
}

async fn boot_standby_with_runner(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
) -> Result<(CloudHypervisorRunner, MetalHostedStandbyVm), PodRuntimeError> {
    let t_boot = Instant::now();
    let StartedMetalVm {
        runner,
        mut running,
        log_forwarder,
        boot,
        runner_init_ms,
        prepare_ms,
        prepare_timings,
        start_ms,
    } = start_metal_hosted_vm(cfg, spec).await?;

    // Start the per-VM platform-peer network worker during standby (zero tenant
    // state: it only forwards static platform peers) so guest-probe's network
    // readiness succeeds immediately and standby VMs never hit the guest
    // network readiness timeout while sitting warm, and claim pays 0 ms here.
    let t_net = Instant::now();
    if let Err(error) = running
        .start_network_worker(&cfg.cw_binary, BOOT_TIMEOUT)
        .await
    {
        log_forwarder.abort();
        let _ = running.stop_discarding_guest_state().await;
        return Err(error.into());
    }
    let network_worker_ms = t_net.elapsed().as_millis();
    let (phase, preboot_ms, prebooted_claim_uid) = if let Some(standby_uid) =
        spec.standby_claim_uid.as_deref()
    {
        let t_preboot = Instant::now();
        let standby_settings = build_hosted_settings_for_claim_uid(cfg, standby_uid, true, &[])?;
        match hosted::preboot_standby_guest(&mut running, standby_settings, BOOT_TIMEOUT).await {
            Ok(hosted::PrebootSettingsOutcome::Accepted) => (
                "standby-preboot",
                Some(t_preboot.elapsed().as_millis()),
                Some(standby_uid.to_owned()),
            ),
            Ok(hosted::PrebootSettingsOutcome::UnsupportedByGuest) => {
                ("standby-preboot-fallback", None, None)
            }
            Err(error) => {
                log_forwarder.abort();
                let _ = running.stop_discarding_guest_state().await;
                return Err(error);
            }
        }
    } else {
        ("standby", None, None)
    };
    if let Some(preboot_ms) = preboot_ms {
        eprintln!(
            "metal-hosted-timing: phase={phase} vcpus={} memory_mib={} disk_gib={} runner_init_ms={} prepare_ms={} prepare_preflight_ms={} prepare_admit_restore_ms={} prepare_runtime_disks_ms={} prepare_state_disks_ms={} prepare_seed_diag_ms={} prepare_pvh_ms={} prepare_cmd_ms={} start_ms={} network_worker_ms={} preboot_ms={} standby_total_ms={}",
            spec.vcpus,
            spec.memory_mib,
            spec.disk_gib,
            runner_init_ms,
            prepare_ms,
            prepare_timings.preflight_and_abi.as_millis(),
            prepare_timings.admit_restore.as_millis(),
            prepare_timings.runtime_disks.as_millis(),
            prepare_timings.state_disks.as_millis(),
            prepare_timings.seed_and_diag.as_millis(),
            prepare_timings.pvh_kernel.as_millis(),
            prepare_timings.command_build.as_millis(),
            start_ms,
            network_worker_ms,
            preboot_ms,
            t_boot.elapsed().as_millis(),
        );
    } else {
        eprintln!(
            "metal-hosted-timing: phase={phase} vcpus={} memory_mib={} disk_gib={} runner_init_ms={} prepare_ms={} prepare_preflight_ms={} prepare_admit_restore_ms={} prepare_runtime_disks_ms={} prepare_state_disks_ms={} prepare_seed_diag_ms={} prepare_pvh_ms={} prepare_cmd_ms={} start_ms={} network_worker_ms={} standby_total_ms={}",
            spec.vcpus,
            spec.memory_mib,
            spec.disk_gib,
            runner_init_ms,
            prepare_ms,
            prepare_timings.preflight_and_abi.as_millis(),
            prepare_timings.admit_restore.as_millis(),
            prepare_timings.runtime_disks.as_millis(),
            prepare_timings.state_disks.as_millis(),
            prepare_timings.seed_and_diag.as_millis(),
            prepare_timings.pvh_kernel.as_millis(),
            prepare_timings.command_build.as_millis(),
            start_ms,
            network_worker_ms,
            t_boot.elapsed().as_millis(),
        );
    }

    let supports_inline_state_disk_resize = runner.initramfs_supports_inline_state_disk_resize();

    Ok((
        runner,
        MetalHostedStandbyVm {
            running,
            log_forwarder,
            prebooted_claim_uid,
            supports_inline_state_disk_resize,
            boot,
        },
    ))
}

/// Activate an already-started standby VM by handing over tenant settings +
/// tokens over vsock. Returns immediately after `hosted::hand_over` succeeds
/// so orchestration can call `store_backend` and admit the guest daemon's very
/// first `BindWorkspace` + `EgressService::Admit` without waiting on
/// `authenticated_guest_terminal_stage` (orchestration still gates readiness on
/// workspace binding and daemon health).
pub async fn activate_metal_hosted_standby(
    standby: MetalHostedStandbyVm,
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
) -> Result<MetalHostedVm, PodRuntimeError> {
    activate_metal_hosted_standby_with_records(standby, cfg, spec, default_record_sink()).await
}

/// Validates that an optional `hotplug_volumes_dir` is strictly contained
/// inside `engine_root` as a real non-symlink directory, preventing any caller
/// from widening per-VM Landlock rules to a shared host directory (#9197).
fn validate_vm_hotplug_volumes_dir(
    engine_root: &Path,
    hotplug_volumes_dir: Option<&Path>,
) -> Result<Option<PathBuf>, PodRuntimeError> {
    let Some(dir) = hotplug_volumes_dir else {
        return Ok(None);
    };
    if !dir.is_absolute()
        || !engine_root.is_absolute()
        || dir.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::Prefix(_)
            )
        })
        || !dir.starts_with(engine_root)
        || dir == engine_root
    {
        return Err(PodRuntimeError::Setting(
            "hotplug_volumes_dir must be strictly contained inside engine_root",
        ));
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|_| PodRuntimeError::Setting("hotplug_volumes_dir must exist before VM launch"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PodRuntimeError::Setting(
            "hotplug_volumes_dir must be a real non-symlink directory",
        ));
    }
    Ok(Some(dir.to_path_buf()))
}

/// Hotplugs persistent volumes onto a running warm standby or restored golden
/// VM via Cloud Hypervisor `PUT /api/v1/vm.add-disk`, rolling back any already
/// attached disks on error. When the guest is already prebooted
/// (`is_prebooted == true`), also sends [`HostedMessage::AttachVolumes`] over
/// vsock so guest PID 1 formats/mounts each disk inside the running workspace
/// container before claim returns.
async fn hotplug_attach_extra_volumes(
    running: &RunningVm,
    cfg: &MetalHostedGuestConfig,
    engine_root: &Path,
    extra_volumes: &[crate::cloud_hypervisor::ExtraVolumeDisk],
    boot_vcpus: u8,
    is_prebooted: bool,
) -> Result<(), PodRuntimeError> {
    if extra_volumes.is_empty() {
        return Ok(());
    }
    let volumes_dir =
        validate_vm_hotplug_volumes_dir(engine_root, cfg.hotplug_volumes_dir.as_deref())?.ok_or(
            PodRuntimeError::Setting("hotplug_volumes_dir required for warm volume attach"),
        )?;
    let mounts: Vec<codewire_vmm_guest_probe::volumes::HostedVolumeMount> = extra_volumes
        .iter()
        .map(|vol| codewire_vmm_guest_probe::volumes::HostedVolumeMount {
            serial: vol.serial.clone(),
            mount_path: vol.mount_path.clone(),
            read_only: vol.read_only,
        })
        .collect();
    codewire_vmm_guest_probe::volumes::validate_volume_mounts(&mounts)
        .map_err(|_| PodRuntimeError::Setting("invalid persistent volume mounts"))?;

    let disk_queues = crate::cloud_hypervisor::virtio_blk_num_queues(boot_vcpus);
    let mut added_ids: Vec<String> = Vec::with_capacity(extra_volumes.len());
    for (idx, vol) in extra_volumes.iter().enumerate() {
        if let Err(err) = running
            .api()
            .add_volume_disk_with_queues(vol, idx, &volumes_dir, disk_queues)
            .await
        {
            for id in added_ids.iter().rev() {
                let _ = running.api().remove_device(id).await;
            }
            return Err(crate::RunnerError::Api(err).into());
        }
        added_ids.push(format!("cw-vol-{idx}"));
    }

    if is_prebooted && let Err(err) = hosted::attach_volumes(running, mounts).await {
        for id in added_ids.iter().rev() {
            let _ = running.api().remove_device(id).await;
        }
        return Err(err);
    }
    Ok(())
}

/// Compute the one-shot `HostedTokens::target_state_disk_bytes` hint for
/// standby activation. Only returns `Some` when host-side `vm.resize-disk`
/// actually ran prior to `Activate` (`pre_resized_state_disk == true`), so a
/// standby whose disk resize is deferred post-Activate never incurs a 2 s
/// guest resize-polling stall.
fn compute_inline_target_state_disk_bytes(
    base_state_disk_bytes: u64,
    target_disk_gib: u32,
    supports_inline_state_disk_resize: bool,
    has_inline_binding: bool,
    pre_resized_state_disk: bool,
) -> Option<u64> {
    let disk_bytes = u64::from(target_disk_gib.max(2)) * 1024 * 1024 * 1024;
    if pre_resized_state_disk
        && disk_bytes > base_state_disk_bytes
        && supports_inline_state_disk_resize
        && has_inline_binding
    {
        Some(metal_unified_disk_bytes(target_disk_gib))
    } else {
        None
    }
}

/// Clears one-shot Activate-only fields on `tokens` before handing them to
/// `MetalSleepControl` so subsequent suspend/resume or hibernate/restore token
/// replays never re-trigger inline `/state` resize polling.
fn clear_one_shot_activate_token_fields(tokens: &mut HostedTokens) {
    tokens.target_state_disk_bytes = None;
}

/// Ensures `TokensAck::state_filesystem_resized` is only emitted when the
/// caller actually requested inline `/state` expansion (`target_state_disk_bytes`
/// was `Some`), preserving wire compatibility with older/rolled-back
/// `cw-metal-worker` binaries whose `TokensAck` uses `deny_unknown_fields`.
fn sanitize_tokens_ack_for_request(ack: &mut TokensAck, requested_inline_disk_resize: bool) {
    if !requested_inline_disk_resize {
        ack.state_filesystem_resized = false;
    }
}

/// Like [`activate_metal_hosted_standby`], routing host-observed pause and
/// hibernate record lines to `record_sink`.
pub async fn activate_metal_hosted_standby_with_records(
    standby: MetalHostedStandbyVm,
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
    record_sink: MetalRecordSink,
) -> Result<MetalHostedVm, PodRuntimeError> {
    let t_activate = Instant::now();
    let MetalHostedStandbyVm {
        mut running,
        log_forwarder,
        prebooted_claim_uid,
        supports_inline_state_disk_resize,
        mut boot,
    } = standby;

    // Universal warm-pool standbys boot at the canonical 1c/1024M base shape
    // and are hotplugged to `spec`'s requested shape on claim (#9057). Sync
    // `boot.settings` and `running` to `spec` before attaching sleep/snapshot
    // control so live checkpoints and hibernations record the claimed shape
    // instead of the standby's boot shape (#9041).
    let norm_vcpus = u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(1);
    let norm_memory_mib = spec.memory_mib.max(512);
    // Preserve the standby's original boot vCPU count before syncing live
    // resources so hotplugged volumes respect Cloud Hypervisor's
    // `num_queues <= boot_vcpus` constraint on resized 1-vCPU standbys.
    let standby_boot_vcpus = boot.settings.vcpus;
    let base_state_disk_bytes = boot.settings.state_disk_bytes;
    let disk_bytes = u64::from(spec.disk_gib.max(2)) * 1024 * 1024 * 1024;
    let target_state_disk_bytes = compute_inline_target_state_disk_bytes(
        base_state_disk_bytes,
        spec.disk_gib,
        supports_inline_state_disk_resize,
        spec.inline_binding.is_some(),
        spec.pre_resized_state_disk,
    );

    let mut tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
        inline_binding: spec.inline_binding.clone().map(Box::new),
        target_state_disk_bytes,
    };
    if tokens.validate().is_err() {
        log_forwarder.abort();
        let _ = running.stop().await;
        return Err(PodRuntimeError::Setting("metal hosted daemon tokens"));
    }

    boot.settings.vcpus = norm_vcpus;
    boot.settings.memory_mib = norm_memory_mib;
    boot.settings.state_disk_bytes = disk_bytes;
    running.update_live_resources(norm_vcpus, norm_memory_mib);

    let t_hand_over = Instant::now();
    let prebooted = prebooted_claim_uid.is_some();
    if !spec.extra_volumes.is_empty()
        && let Err(error) = hotplug_attach_extra_volumes(
            &running,
            cfg,
            &boot.engine_root,
            &spec.extra_volumes,
            standby_boot_vcpus,
            prebooted,
        )
        .await
    {
        log_forwarder.abort();
        let _ = running.stop().await;
        return Err(error);
    }
    let mut tokens_ack = if let Some(expected_uid) = prebooted_claim_uid {
        if spec.inline_binding.is_none() && spec.claim_uid != expected_uid {
            if !spec.extra_volumes.is_empty() {
                let _ = hosted::detach_volumes(&running, Vec::new()).await;
            }
            log_forwarder.abort();
            let _ = running.stop().await;
            return Err(PodRuntimeError::Setting(
                "prebooted standby claim_uid mismatch",
            ));
        }
        match hosted::send_tokens_with_ack(&running, tokens.clone()).await {
            Ok(ack) => ack,
            Err(error) => {
                if !spec.extra_volumes.is_empty() {
                    let _ = hosted::detach_volumes(&running, Vec::new()).await;
                }
                log_forwarder.abort();
                let _ = running.stop().await;
                return Err(error);
            }
        }
    } else {
        let res = match build_hosted_settings(cfg, spec) {
            Ok(settings) => hosted::hand_over_with_ack(&running, settings, tokens.clone()).await,
            Err(error) => Err(error),
        };
        match res {
            Ok(ack) => ack,
            Err(error) => {
                if !spec.extra_volumes.is_empty() {
                    let _ = hosted::detach_volumes(&running, Vec::new()).await;
                }
                log_forwarder.abort();
                let _ = running.stop().await;
                return Err(error);
            }
        }
    };
    sanitize_tokens_ack_for_request(&mut tokens_ack, target_state_disk_bytes.is_some());
    let hand_over_ms = t_hand_over.elapsed().as_millis();

    clear_one_shot_activate_token_fields(&mut tokens);
    let sleep = match sleep::MetalSleepControl::attach(
        &running,
        tokens,
        boot,
        std::sync::Arc::new(hibernate::HibernateControl::normal()),
        record_sink,
    ) {
        Ok(sleep) => sleep,
        Err(error) => {
            log_forwarder.abort();
            let _ = running.stop().await;
            return Err(error);
        }
    };

    eprintln!(
        "metal-hosted-timing: phase=activate vm_id={} prebooted={} inline_bound={} hand_over_ms={} activate_total_ms={}",
        spec.vm_id,
        prebooted,
        tokens_ack.inline_bound,
        hand_over_ms,
        t_activate.elapsed().as_millis(),
    );

    let refusals = Mutex::new(egress_signal::RefusalSignal::with_vm_id(
        running.generation(),
        spec.vm_id.clone(),
        Instant::now(),
    ));
    Ok(MetalHostedVm {
        running,
        guest_log_task: Some(log_forwarder.into_task()),
        sleep,
        refusals,
        tokens_ack,
    })
}

/// Boot a full Codewire hosted guest (`cw-daemon` + `sshd` + `cw-egress` broker)
/// using `CloudHypervisorRunner` and wait for guest terminal readiness.
pub async fn boot_metal_hosted_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
) -> Result<MetalHostedVm, PodRuntimeError> {
    boot_metal_hosted_vm_with_records(cfg, spec, default_record_sink()).await
}

/// Like [`boot_metal_hosted_vm`], routing host-observed pause and hibernate
/// record lines to `record_sink` and attempting hibernate restore when
/// `spec.restore_generation` is set.
pub async fn boot_metal_hosted_vm_with_records(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
    record_sink: MetalRecordSink,
) -> Result<MetalHostedVm, PodRuntimeError> {
    let t_total = Instant::now();
    // Validate settings and tokens up front before booting Cloud Hypervisor so
    // bad specs fail fast without spinning up a VM.
    let hosted_settings = build_hosted_settings(cfg, spec)?;
    let tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
        inline_binding: spec.inline_binding.clone().map(Box::new),
        target_state_disk_bytes: None,
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("metal hosted daemon tokens"))?;

    if let Some(expected_gen) = spec.restore_generation {
        if let Some(restored) = sleep::try_restore_metal_hosted_hibernate(
            cfg,
            spec,
            expected_gen,
            std::sync::Arc::clone(&record_sink),
        )
        .await?
        {
            return Ok(restored);
        }
    } else {
        crate::pod_runtime::snapshot_checkpoint::clear_all_restore_artifacts(&spec.engine_root);
    }

    let StartedMetalVm {
        runner,
        mut running,
        log_forwarder,
        mut boot,
        runner_init_ms,
        prepare_ms,
        prepare_timings,
        start_ms,
    } = start_metal_hosted_vm(
        cfg,
        &MetalHostedStandbySpec {
            engine_root: spec.engine_root.clone(),
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            disk_gib: spec.disk_gib,
            custom_image: spec.custom_image.clone(),
            standby_claim_uid: None,
            workspace_block_device: spec.workspace_block_device.clone(),
            nested_kvm: spec.nested_kvm,
            extra_volumes: spec.extra_volumes.clone(),
        },
    )
    .await?;
    boot.runner = Some(runner);

    // Overlap host network worker startup with hosted settings + tokens
    // handover (guest PID 1 binds the hosted control vsock listener before
    // spawning the network agent, so Settings + Tokens arrive before
    // `hosted.prepare` even wakes up).
    let t_net_and_handover = Instant::now();
    let hosted_handle = running.hosted_control_handle();
    let tokens_for_handover = tokens.clone();
    let tokens_ack = match tokio::try_join!(
        async {
            running
                .start_network_worker(&cfg.cw_binary, BOOT_TIMEOUT)
                .await
                .map_err(PodRuntimeError::from)
        },
        hosted::hand_over_with_ack_handle(&hosted_handle, hosted_settings, tokens_for_handover),
    ) {
        Ok(((), ack)) => ack,
        Err(error) => {
            log_forwarder.abort();
            let _ = running.stop_discarding_guest_state().await;
            return Err(error);
        }
    };
    let net_and_handover_ms = t_net_and_handover.elapsed().as_millis();

    let sleep = match sleep::MetalSleepControl::attach(
        &running,
        tokens,
        boot,
        std::sync::Arc::new(hibernate::HibernateControl::normal()),
        record_sink,
    ) {
        Ok(sleep) => sleep,
        Err(error) => {
            log_forwarder.abort();
            let _ = running.stop_discarding_guest_state().await;
            return Err(error);
        }
    };

    eprintln!(
        "metal-hosted-timing: phase=cold-boot vm_id={} vcpus={} memory_mib={} disk_gib={} runner_init_ms={} prepare_ms={} prepare_preflight_ms={} prepare_admit_restore_ms={} prepare_runtime_disks_ms={} prepare_state_disks_ms={} prepare_seed_diag_ms={} prepare_pvh_ms={} prepare_cmd_ms={} start_ms={} net_and_handover_ms={} inline_bound={} daemon_ready={} total_ms={}",
        spec.vm_id,
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        runner_init_ms,
        prepare_ms,
        prepare_timings.preflight_and_abi.as_millis(),
        prepare_timings.admit_restore.as_millis(),
        prepare_timings.runtime_disks.as_millis(),
        prepare_timings.state_disks.as_millis(),
        prepare_timings.seed_and_diag.as_millis(),
        prepare_timings.pvh_kernel.as_millis(),
        prepare_timings.command_build.as_millis(),
        start_ms,
        net_and_handover_ms,
        tokens_ack.inline_bound,
        tokens_ack.daemon_ready,
        t_total.elapsed().as_millis(),
    );

    let refusals = Mutex::new(egress_signal::RefusalSignal::with_vm_id(
        running.generation(),
        spec.vm_id.clone(),
        Instant::now(),
    ));
    Ok(MetalHostedVm {
        running,
        guest_log_task: Some(log_forwarder.into_task()),
        sleep,
        refusals,
        tokens_ack,
    })
}

fn build_metal_oci_pull_request(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalOciPullSpec,
    catalog: String,
) -> Result<OciPullRequest, PodRuntimeError> {
    let egress_stream_addr: SocketAddrV4 = cfg
        .hosted_env
        .get(codewire_daemon_proto::EGRESS_STREAM_ADDR_ENV)
        .and_then(|raw| raw.trim().parse().ok())
        .filter(|addr| cfg.platform_peers.contains(addr))
        .ok_or(PodRuntimeError::Setting(
            codewire_daemon_proto::EGRESS_STREAM_ADDR_ENV,
        ))?;
    let cluster_dns_ip: Option<Ipv4Addr> = cfg
        .hosted_env
        .get(codewire_daemon_proto::CLUSTER_DNS_IP_ENV)
        .and_then(|raw| raw.trim().parse().ok());
    let oci_mirror_addr = resolve_metal_oci_mirror_addr(cfg)?;
    if spec.egress_token.trim().is_empty() || spec.pod_uid.is_nil() {
        return Err(PodRuntimeError::Setting("metal oci pull credentials"));
    }
    Ok(OciPullRequest {
        image_reference: spec.image_reference.clone(),
        pod_uid: spec.pod_uid,
        egress_stream_addr,
        cluster_dns_ip,
        oci_mirror_addr,
        egress_token: Zeroizing::new(spec.egress_token.clone()),
        cw_runtime_catalog_generation: catalog,
        vcpus: u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(2),
        memory_mib: spec.memory_mib.max(1024),
        target_directory: spec.target_directory.clone(),
        network_worker_executable: Some(cfg.cw_binary.clone()),
        erofs_enabled: spec.erofs_enabled,
        erofs_cached_layers: spec.erofs_cached_layers.clone(),
        erofs_allowed_upload_keys: spec.erofs_allowed_upload_keys.clone(),
    })
}

/// Pre-boot a zero-secret, single-use Phase 1 OCI pull VM with a pre-assigned
/// sparse staging `image.raw` disk.
pub async fn boot_metal_warm_oci_pull_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalWarmOciPullSpec,
) -> Result<MetalWarmOciPullVm, PodRuntimeError> {
    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let vcpus = u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(2);
    let memory_mib = spec.memory_mib.max(1024);
    let t_boot = Instant::now();
    let vm = runner
        .boot_warm_oci_pull_vm(&catalog, vcpus, memory_mib, std::future::pending())
        .await?;
    eprintln!(
        "metal-hosted-timing: phase=oci-pull-warm-boot pid={} boot_ms={}",
        vm.pid(),
        t_boot.elapsed().as_millis(),
    );
    Ok(MetalWarmOciPullVm {
        vm,
        cw_runtime_catalog_generation: catalog,
    })
}

/// Execute a single OCI pull+unpack on a pre-booted [`MetalWarmOciPullVm`],
/// consuming it so the VM is never reused across pulls.
pub async fn execute_metal_oci_pull_on_warm_vm(
    vm: MetalWarmOciPullVm,
    cfg: &MetalHostedGuestConfig,
    spec: &MetalOciPullSpec,
) -> Result<CustomImageDiskRecord, PodRuntimeError> {
    let request = build_metal_oci_pull_request(cfg, spec, vm.cw_runtime_catalog_generation)?;
    let t_pull = Instant::now();
    let admitted =
        CloudHypervisorRunner::execute_oci_pull_on_warm_vm(vm.vm, request, std::future::pending())
            .await?;
    eprintln!(
        "metal-hosted-timing: phase=oci-pull-warm image={} build_id={} pull_ms={}",
        admitted.record.image_reference,
        admitted.record.build_id,
        t_pull.elapsed().as_millis(),
    );
    Ok(admitted.record)
}

const GOLDEN_PULL_KEY_DOMAIN: &[u8] = b"codewire-metal-golden-pull-v1\0";

/// Compute the content-addressed cache key for the zero-secret Phase-1 OCI
/// pull VM golden snapshot. Any change to `artifacts.lock`,
/// `cw-runtime.lock.json`, or normalized `(vcpus, memory_mib)` produces a
/// distinct key so stale golden pull snapshots auto-invalidate on deploy.
pub fn compute_golden_pull_vm_key(
    cfg: &MetalHostedGuestConfig,
    vcpus: u32,
    memory_mib: u32,
) -> Result<String, PodRuntimeError> {
    let artifacts_lock = fs::read(cfg.runtime_root.join("artifacts.lock"))?;
    let cw_runtime_lock = fs::read(cfg.runtime_root.join("cw-runtime.lock.json"))?;
    let mut hasher = Sha256::new();
    hasher.update(GOLDEN_PULL_KEY_DOMAIN);
    feed_hash_field(&mut hasher, &artifacts_lock);
    feed_hash_field(&mut hasher, &cw_runtime_lock);
    let norm_vcpus = u8::try_from(vcpus.clamp(1, 8)).unwrap_or(4);
    let norm_memory_mib = memory_mib.clamp(512, 4_096);
    hasher.update([norm_vcpus]);
    hasher.update(norm_memory_mib.to_le_bytes());
    Ok(format!("{:x}", hasher.finalize()))
}

/// Capture a single zero-secret Phase-1 OCI pull VM golden snapshot into
/// `output_dir`, immediately stopping the template VMM so 0 idle RAM remains.
pub async fn capture_metal_golden_oci_pull_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalWarmOciPullSpec,
    output_dir: &Path,
    key: String,
) -> Result<GoldenPullVmManifest, PodRuntimeError> {
    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let vcpus = u8::try_from(spec.vcpus.clamp(1, 8)).unwrap_or(4);
    let memory_mib = spec.memory_mib.clamp(512, 4_096);
    let t_capture = Instant::now();
    let manifest = runner
        .capture_golden_oci_pull_vm(
            &catalog,
            vcpus,
            memory_mib,
            output_dir,
            key,
            std::future::pending(),
        )
        .await?;
    eprintln!(
        "metal-hosted-timing: phase=oci-pull-golden-capture key={} vcpus={} memory_mib={} capture_ms={}",
        &manifest.key[..12.min(manifest.key.len())],
        manifest.vcpus,
        manifest.memory_mib,
        t_capture.elapsed().as_millis(),
    );
    Ok(manifest)
}

/// `MAP_PRIVATE` CoW-fork a disposable Phase-1 OCI pull VM from a staged
/// golden pull bundle and execute one OCI pull+unpack into
/// `spec.target_directory`.
pub async fn pull_metal_oci_image_from_golden(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalOciPullSpec,
    manifest: &GoldenPullVmManifest,
    staged_golden_dir: &Path,
) -> Result<CustomImageDiskRecord, PodRuntimeError> {
    let expected_key = compute_golden_pull_vm_key(cfg, manifest.vcpus, manifest.memory_mib)?;
    if manifest.key != expected_key {
        return Err(PodRuntimeError::Setting(
            "golden pull VM snapshot key does not match current runtime/shape",
        ));
    }
    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let request = build_metal_oci_pull_request(cfg, spec, catalog)?;
    let t_pull = Instant::now();
    let admitted = runner
        .run_oci_pull_vm_from_golden(request, manifest, staged_golden_dir, std::future::pending())
        .await?;
    eprintln!(
        "metal-hosted-timing: phase=oci-pull-golden-fork image={} build_id={} pull_ms={}",
        admitted.record.image_reference,
        admitted.record.build_id,
        t_pull.elapsed().as_millis(),
    );
    Ok(admitted.record)
}

/// Run the isolated Phase 1 arbitrary-OCI pull+unpack VM for `metal-v2`,
/// streaming layers through `cw-egress` (`StreamPurpose::ImagePull`) and
/// sealing `image.raw` (`0400`) + host-owned `record.json` into
/// `spec.target_directory`.
pub async fn pull_metal_oci_image(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalOciPullSpec,
) -> Result<CustomImageDiskRecord, PodRuntimeError> {
    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let request = build_metal_oci_pull_request(cfg, spec, catalog)?;
    let t_pull = Instant::now();
    let admitted = runner
        .run_oci_pull_vm(request, std::future::pending())
        .await?;
    eprintln!(
        "metal-hosted-timing: phase=oci-pull image={} build_id={} pull_ms={}",
        admitted.record.image_reference,
        admitted.record.build_id,
        t_pull.elapsed().as_millis(),
    );
    Ok(admitted.record)
}

/// Resolve and validate the optional Phase 1 pull-through OCI mirror endpoint
/// configured on `cfg`.
///
/// Reads `cfg.oci_mirror_addr` first and falls back to
/// `cfg.hosted_env[CODEWIRE_OCI_MIRROR_ADDR]` when a caller supplies it there.
pub fn resolve_metal_oci_mirror_addr(
    cfg: &MetalHostedGuestConfig,
) -> Result<Option<SocketAddrV4>, PodRuntimeError> {
    let raw = cfg
        .oci_mirror_addr
        .as_deref()
        .or_else(|| {
            cfg.hosted_env
                .get(codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV)
                .map(String::as_str)
        })
        .map(str::trim)
        .filter(|value| !value.is_empty());
    raw.map(|value| {
        codewire_egress_policy::platform_peer(value).map_err(|_| {
            PodRuntimeError::Setting(codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV)
        })
    })
    .transpose()
}

pub fn build_hosted_settings(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
) -> Result<HostedSettings, PodRuntimeError> {
    let volume_mounts: Vec<codewire_vmm_guest_probe::volumes::HostedVolumeMount> = spec
        .extra_volumes
        .iter()
        .map(|vol| codewire_vmm_guest_probe::volumes::HostedVolumeMount {
            serial: vol.serial.clone(),
            mount_path: vol.mount_path.clone(),
            read_only: vol.read_only,
        })
        .collect();
    build_hosted_settings_for_claim_uid(cfg, &spec.claim_uid, false, &volume_mounts)
}

fn build_hosted_settings_for_claim_uid(
    cfg: &MetalHostedGuestConfig,
    claim_uid: &str,
    preboot_without_tokens: bool,
    volume_mounts: &[codewire_vmm_guest_probe::volumes::HostedVolumeMount],
) -> Result<HostedSettings, PodRuntimeError> {
    let mut env_map = cfg.hosted_env.clone();
    env_map.insert(
        "CODEWIRE_WORKSPACE_SHIM_ADDR".to_owned(),
        format!("127.0.0.1:{HOSTED_DAEMON_GUEST_PORT}"),
    );
    env_map.insert("CODEWIRE_POD_UID".to_owned(), claim_uid.to_owned());
    if let Some(pubkey) = cfg
        .inline_binding_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        env_map.insert(
            codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV.to_owned(),
            pubkey.to_owned(),
        );
    }
    if preboot_without_tokens {
        env_map.insert(
            codewire_daemon_proto::PREBOOT_STANDBY_ENV.to_owned(),
            "true".to_owned(),
        );
    }
    if cfg.host_tailnet_enabled {
        env_map.insert(
            codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV.to_owned(),
            "true".to_owned(),
        );
    }
    env_map
        .entry("HOME".to_owned())
        .or_insert_with(|| "/home/codewire".to_owned());
    env_map
        .entry("USER".to_owned())
        .or_insert_with(|| "codewire".to_owned());

    let hosted_settings = HostedSettings {
        environment: env_map,
        binding_tls_roots: read_optional_roots(&cfg.binding_tls_roots_dir)?,
        coordinator_extra_roots: BTreeMap::new(),
        preboot_without_tokens,
        volume_mounts: volume_mounts.to_vec(),
    };
    hosted_settings
        .validate()
        .map_err(|_| PodRuntimeError::Setting("metal hosted daemon settings"))?;
    Ok(hosted_settings)
}

fn read_optional_roots(dir: &std::path::Path) -> Result<BTreeMap<String, String>, PodRuntimeError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.into()),
    };
    let mut out = BTreeMap::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|n| !n.starts_with('.')) else {
            continue;
        };
        let bytes = std::fs::read(entry.path())?;
        let text =
            String::from_utf8(bytes).map_err(|_| PodRuntimeError::Setting("binding_tls_roots"))?;
        out.insert(name.to_owned(), text);
    }
    Ok(out)
}

static TEMPLATE_FORMAT_LOCK: Mutex<()> = Mutex::new(());

/// Ensure a pre-formatted sparse empty ext4 (`-O verity`) state disk template
/// exists for `disk_gib` under `template_root` and clone it (CoW reflink where
/// supported, else sparse `SEEK_DATA`/`copy_file_range`) into
/// `<engine_root>/vms/<POD_VM_ID>/disks/state.raw`.
///
/// Skipping per-VM `mkfs.ext4` cuts `prepare_hosted` from ~350 ms to ~1–20 ms.
/// If `<engine_root>` already contains `state.raw` (e.g. stop -> start resume),
/// returns `Ok(None)` without touching the existing disk.
/// Total byte length of a unified hosted `state.raw` disk for `disk_gib`
/// (`max(disk_gib, 2) * 1 GiB + DEFAULT_DOCKER_DISK_BYTES + DEFAULT_ROOT_DISK_BYTES`),
/// matching `PodSettings::unified_disk_bytes()` and `hibernate::admit_record_in`.
pub const fn metal_unified_disk_bytes(disk_gib: u32) -> u64 {
    let clamped_gib = if disk_gib < 2 { 2 } else { disk_gib };
    (clamped_gib as u64) * 1024 * 1024 * 1024
        + crate::state::DEFAULT_DOCKER_DISK_BYTES
        + super::settings::DEFAULT_ROOT_DISK_BYTES
}

pub fn seed_empty_state_disk_from_template(
    template_root: &Path,
    engine_root: &Path,
    disk_gib: u32,
) -> Result<Option<(PathBuf, &'static str)>, PodRuntimeError> {
    let disk_gib = disk_gib.max(2);
    // Match `PodSettings::unified_disk_bytes()`
    // (`state_disk_bytes + DEFAULT_DOCKER_DISK_BYTES + DEFAULT_ROOT_DISK_BYTES`),
    // which `boot_request` expects for `HostedVolumeLayout::Unified` with Docker enabled.
    let disk_bytes = metal_unified_disk_bytes(disk_gib);
    let vm_dir = engine_root.join("vms").join(POD_VM_ID.to_string());
    let disks_dir = vm_dir.join("disks");
    let dst = disks_dir.join("state.raw");
    if dst.exists() {
        return Ok(None);
    }

    ensure_private_dir(template_root)?;
    // Versioned template key (`-fc-`) so existing nodes seed a fresh
    // `verity,fast_commit` ext4 state template instead of reusing pre-fast_commit
    // templates on disk.
    let template_engine =
        ensure_private_dir(&template_root.join(format!("unified-docker-fc-{disk_gib}g")))?;
    let template_path = {
        let _guard = TEMPLATE_FORMAT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::ensure_empty_state_disk(&template_engine, POD_VM_ID, disk_bytes)?
    };

    ensure_private_dir(&engine_root.join("vms"))?;
    ensure_private_dir(&vm_dir)?;
    ensure_private_dir(&disks_dir)?;
    let source = File::open(&template_path)?;
    let (_target, mode) = crate::fs_clone::clone_or_copy_unsynced(&source, &dst, |_| Ok(()))?;
    Ok(Some((dst, mode.as_str())))
}

pub const GOLDEN_SNAPSHOT_SCHEMA_VERSION: u32 = 4;
pub const GOLDEN_MANIFEST_FILE: &str = "manifest.json";
const GOLDEN_KEY_DOMAIN: &[u8] = b"codewire-metal-golden-v3\0";

/// Serializable metadata for a content-addressed golden snapshot captured
/// post-systemd/post-boot (when supported by the guest initramfs, with
/// `preboot_without_tokens = true`, zero secrets/tokens/keys on disk, and
/// machine-id + CRNG reset on restore/activate) or pre-handover fallback.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GoldenSnapshotManifest {
    pub schema_version: u32,
    pub key: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub workspace_image: String,
    pub checkpoint_id: uuid::Uuid,
    pub source_environment_id: uuid::Uuid,
    pub source_generation: u64,
    pub config_sha256: String,
    pub state_sha256: String,
    pub memory_bytes: u64,
    pub setup_disk_bytes: Option<u64>,
    pub vmm_sha256: String,
    pub unified_disk: bool,
    pub cw_runtime_catalog_generation: Option<String>,
    pub daemon_vsock_port: u32,
    pub image_disk: Option<CheckpointImageDisk>,
    /// When `Some`, the golden snapshot was captured post-systemd/post-boot
    /// (`preboot_without_tokens = true`) with zero secrets/tokens/keys and
    /// `systemd` + unbound `cw-daemon` already running under this ephemeral
    /// standby claim UID (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prebooted_claim_uid: Option<String>,
    /// When `true`, the workspace disk state is stored as a read-only `dm-thin`
    /// logical volume (`cw-gld-<key16>`) rather than `disks/state.raw` inside
    /// the golden directory, and restore must supply an O(1) cloned
    /// `workspace_block_device`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dm_thin_backed: bool,
    /// Exact byte length of `vmm/state.json` verified at snapshot seal time
    /// so subsequent golden restores can skip re-hashing `state.json` (#8841).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_bytes: Option<u64>,
}

impl GoldenSnapshotManifest {
    fn from_restore(
        key: String,
        spec: &MetalHostedStandbySpec,
        workspace_image: &str,
        restore: &RestoreBoot,
        prebooted_claim_uid: Option<String>,
    ) -> Self {
        Self {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key,
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            disk_gib: spec.disk_gib,
            workspace_image: workspace_image.to_owned(),
            checkpoint_id: restore.checkpoint_id,
            source_environment_id: restore.source_environment_id,
            source_generation: restore.source_generation,
            config_sha256: restore.config_sha256.clone(),
            state_sha256: restore.state_sha256.clone(),
            memory_bytes: restore.memory_bytes,
            setup_disk_bytes: restore.setup_disk_bytes,
            vmm_sha256: restore.vmm_sha256.clone(),
            unified_disk: restore.unified_disk,
            cw_runtime_catalog_generation: restore.cw_runtime_catalog_generation.clone(),
            daemon_vsock_port: restore.daemon_vsock_port,
            image_disk: restore.image_disk.clone(),
            prebooted_claim_uid,
            dm_thin_backed: spec.workspace_block_device.is_some(),
            state_bytes: restore.state_bytes,
        }
    }

    pub fn to_restore_boot(&self) -> RestoreBoot {
        self.to_restore_boot_inner(false)
    }

    /// Build a [`RestoreBoot`] for a golden snapshot whose `config.json` and
    /// `state.json` SHA-256 digests were already verified at seal time inside
    /// a root-owned sealed directory (#8841).
    pub fn to_sealed_restore_boot(&self) -> RestoreBoot {
        self.to_restore_boot_inner(self.state_bytes.is_some())
    }

    fn to_restore_boot_inner(&self, sealed_verified: bool) -> RestoreBoot {
        RestoreBoot {
            checkpoint_id: self.checkpoint_id,
            source_environment_id: self.source_environment_id,
            config_sha256: self.config_sha256.clone(),
            state_sha256: self.state_sha256.clone(),
            memory_bytes: self.memory_bytes,
            setup_disk_bytes: self.setup_disk_bytes,
            vmm_sha256: self.vmm_sha256.clone(),
            source_generation: self.source_generation,
            skill_snapshot_sha256: None,
            environment_projection_sha256: None,
            managed_credential_clients: Default::default(),
            docker: true,
            unified_disk: self.unified_disk,
            cw_runtime_catalog_generation: self.cw_runtime_catalog_generation.clone(),
            daemon_vsock_port: self.daemon_vsock_port,
            intercept: false,
            image_disk: self.image_disk.clone(),
            bound_secrets: Default::default(),
            state_identity: None,
            state_bytes: self.state_bytes,
            sealed_verified,
        }
    }
}

fn feed_hash_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Compute the content-addressed cache key for a pre-handover golden snapshot.
///
/// Any change to `artifacts.lock` (Cloud Hypervisor, kernel, initramfs),
/// `cw-runtime.lock.json` (`cw`, `cw-daemon`), workspace image disk ID/build,
/// workspace image ref, or normalized VM shape produces a distinct key so
/// snapshots automatically invalidate with zero manual intervention.
pub fn compute_golden_snapshot_key(
    cfg: &MetalHostedGuestConfig,
    vcpus: u32,
    memory_mib: u32,
    disk_gib: u32,
) -> Result<String, PodRuntimeError> {
    compute_golden_snapshot_key_for_image(cfg, vcpus, memory_mib, disk_gib, None)
}

/// Content-addressed golden snapshot key for either the baked default `systemd`
/// workspace image (`custom = None`) or a sealed custom OCI image
/// (`custom = Some((normalized_image_ref, build_id))`), with `nested_kvm = false`.
pub fn compute_golden_snapshot_key_for_image(
    cfg: &MetalHostedGuestConfig,
    vcpus: u32,
    memory_mib: u32,
    disk_gib: u32,
    custom: Option<(&str, &str)>,
) -> Result<String, PodRuntimeError> {
    compute_golden_snapshot_key_for_image_with_nested_kvm(
        cfg, vcpus, memory_mib, disk_gib, custom, false,
    )
}

/// Content-addressed golden snapshot key for either the baked default `systemd`
/// workspace image (`custom = None`) or a sealed custom OCI image
/// (`custom = Some((normalized_image_ref, build_id))`), keyed separately when
/// `nested_kvm` is enabled so `nested=on` and `nested=off` golden snapshots
/// never cross-contaminate.
pub fn compute_golden_snapshot_key_for_image_with_nested_kvm(
    cfg: &MetalHostedGuestConfig,
    vcpus: u32,
    memory_mib: u32,
    disk_gib: u32,
    custom: Option<(&str, &str)>,
    nested_kvm: bool,
) -> Result<String, PodRuntimeError> {
    let artifacts_lock = fs::read(cfg.runtime_root.join("artifacts.lock"))?;
    let cw_runtime_lock = fs::read(cfg.runtime_root.join("cw-runtime.lock.json"))?;
    let mut hasher = Sha256::new();
    hasher.update(GOLDEN_KEY_DOMAIN);
    feed_hash_field(&mut hasher, &artifacts_lock);
    feed_hash_field(&mut hasher, &cw_runtime_lock);
    match custom {
        Some((image_ref, build_id)) => {
            feed_hash_field(&mut hasher, b"custom-oci");
            feed_hash_field(&mut hasher, build_id.as_bytes());
            feed_hash_field(&mut hasher, image_ref.as_bytes());
        }
        None => {
            feed_hash_field(&mut hasher, cfg.image_disk_id.as_bytes());
            feed_hash_field(&mut hasher, cfg.image_disk_build_id.as_bytes());
            feed_hash_field(&mut hasher, cfg.workspace_image.as_bytes());
        }
    }
    let norm_vcpus = u8::try_from(vcpus.clamp(1, 64)).unwrap_or(1);
    let norm_memory_mib = memory_mib.max(512);
    let norm_disk_gib = disk_gib.max(2);
    hasher.update([norm_vcpus]);
    hasher.update(norm_memory_mib.to_le_bytes());
    hasher.update(norm_disk_gib.to_le_bytes());
    feed_hash_field(
        &mut hasher,
        if custom.is_some() {
            b"auto"
        } else {
            b"systemd"
        },
    );
    feed_hash_field(&mut hasher, b"broker");
    if nested_kvm {
        feed_hash_field(&mut hasher, b"nested-kvm");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Boot a clean unclaimed standby VM (post-systemd/post-boot when
/// `spec.standby_claim_uid` is `Some` and supported by the guest initramfs,
/// with zero secrets/tokens/keys on disk), pause + snapshot it, stop the
/// template VMM so 0 idle RAM remains, and write the self-contained golden
/// bundle into `output_dir` (`manifest.json`, `vmm/*`, `disks/state.raw`).
pub async fn capture_metal_hosted_golden_snapshot(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
    output_dir: &Path,
    key: String,
) -> Result<GoldenSnapshotManifest, PodRuntimeError> {
    let t_capture = Instant::now();
    let (runner, mut standby) = boot_standby_with_runner(cfg, spec).await?;
    let prebooted_claim_uid = standby.prebooted_claim_uid.clone();
    let op_id = uuid::Uuid::new_v4();
    let hibernation = match runner.hibernate(&mut standby.running, op_id).await {
        Ok(hibernation) => hibernation,
        Err(error) => {
            standby.log_forwarder.abort();
            let _ = standby.running.stop().await;
            return Err(error.into());
        }
    };
    standby.log_forwarder.abort();

    let vm_dir = spec.engine_root.join("vms").join(POD_VM_ID.to_string());
    let src_vmm = vm_dir.join("checkpoints").join(CHECKPOINT_IN);
    let src_state_disk = vm_dir.join("disks").join("state.raw");

    let out_root = ensure_private_dir(output_dir)?;
    let out_vmm = ensure_private_dir(&out_root.join("vmm"))?;
    let out_disks = ensure_private_dir(&out_root.join("disks"))?;

    for name in CHECKPOINT_VMM_FILES {
        let src = src_vmm.join(name);
        let dst = out_vmm.join(name);
        move_or_clone_file(&src, &dst, 0o400)?;
    }
    for name in CHECKPOINT_VMM_OPTIONAL_FILES {
        let src = src_vmm.join(name);
        if src.exists() {
            let dst = out_vmm.join(name);
            move_or_clone_file(&src, &dst, 0o400)?;
        }
    }
    if spec.workspace_block_device.is_none() {
        move_or_clone_file(&src_state_disk, &out_disks.join("state.raw"), 0o400)?;
        let src_docker_disk = vm_dir.join("disks").join("docker.raw");
        if src_docker_disk.exists() {
            move_or_clone_file(&src_docker_disk, &out_disks.join("docker.raw"), 0o400)?;
        }
    }

    let workspace_image = spec
        .custom_image
        .as_ref()
        .map(|custom| custom.image_ref.as_str())
        .unwrap_or(cfg.workspace_image.as_str());
    let manifest = GoldenSnapshotManifest::from_restore(
        key,
        spec,
        workspace_image,
        &hibernation.restore,
        prebooted_claim_uid,
    );
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| PodRuntimeError::Setting("encode golden snapshot manifest"))?;
    let manifest_path = out_root.join(GOLDEN_MANIFEST_FILE);
    let mut file = File::create(&manifest_path)?;
    file.write_all(&manifest_bytes)?;
    file.sync_all()?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;

    eprintln!(
        "metal-hosted-timing: phase=golden-capture key={} post_systemd={} vcpus={} memory_mib={} disk_gib={} memory_write_ms={} capture_total_ms={}",
        &manifest.key[..12.min(manifest.key.len())],
        manifest.prebooted_claim_uid.is_some(),
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        hibernation.timings.memory_write.as_millis(),
        t_capture.elapsed().as_millis(),
    );

    Ok(manifest)
}

fn move_or_clone_file(src: &Path, dst: &Path, mode: u32) -> Result<(), PodRuntimeError> {
    if fs::rename(src, dst).is_err() {
        let source = File::open(src)?;
        let (_target, _mode) = crate::fs_clone::clone_or_copy(&source, dst, |_| Ok(()))?;
        let _ = fs::remove_file(src);
    }
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn is_sealed_shared_ro_metadata(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    // SAFETY: `geteuid` takes no arguments and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let owner_ok = if euid == 0 {
        meta.uid() == 0
    } else {
        meta.uid() == 0 || meta.uid() == euid
    };
    meta.file_type().is_file() && owner_ok && (meta.mode() & 0o7777) == 0o444
}

/// Returns `true` when `path` is a regular file sealed read-only and
/// world-readable (`0o444`, no write bits) so it can be hardlinked directly
/// into a per-VM `engine_root` without cloning, fsync, or per-VM `chown`.
fn is_sealed_shared_ro_file(path: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt as _;

    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    is_sealed_shared_ro_metadata(&meta)
}

/// Stage a cached sealed custom OCI image disk (`image.raw` + `record.json`)
/// into `<engine_root>/image-disks/custom/`.
///
/// Pins `cache_dir` once via an open directory descriptor (`O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`) and resolves both `image.raw` and `record.json`
/// relative to that pinned descriptor so a concurrent cache-directory swap
/// during node startup or refresh can never mix `image.raw` and `record.json`
/// from different builds. When the sealed source files are `0o444` read-only,
/// hardlinks them directly (zero clone, zero fsync, shared kernel page cache)
/// and omits them from `created_paths` so the caller never `chown`s the shared
/// root-owned inode. Falls back to unsynced CoW reflink/copy + `0o400` on
/// cross-device or legacy `0o400` caches (#8109).
pub fn stage_custom_oci_image_disk(
    cache_dir: &Path,
    engine_root: &Path,
) -> Result<(PathBuf, Vec<PathBuf>), PodRuntimeError> {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let cache_dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(cache_dir)?;
    let image_disks_dir = ensure_private_dir(&engine_root.join("image-disks"))?;
    let custom_dir = ensure_private_dir(&image_disks_dir.join("custom"))?;
    let custom_dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&custom_dir)?;
    let mut created_paths = vec![image_disks_dir, custom_dir.clone()];
    for file_name in ["image.raw", "record.json"] {
        let dst_path = custom_dir.join(file_name);
        if dst_path.exists() {
            continue;
        }
        let src_fd = rustix::fs::openat(
            cache_dir_fd.as_fd(),
            file_name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let src = File::from(src_fd);
        let meta = src.metadata()?;
        if is_sealed_shared_ro_metadata(&meta)
            && rustix::fs::linkat(
                cache_dir_fd.as_fd(),
                file_name,
                custom_dir_fd.as_fd(),
                file_name,
                rustix::fs::AtFlags::empty(),
            )
            .is_ok()
        {
            continue;
        }
        let (_target, _mode) =
            crate::fs_clone::clone_or_copy_unsynced(&src, &dst_path, |_| Ok(()))?;
        fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o400))?;
        created_paths.push(dst_path);
    }
    Ok((custom_dir, created_paths))
}

/// Stage up to `MAX_EROFS_LAYER_DISKS` sealed `.erofs` layer disks into
/// `<engine_root>/image-disks/erofs-layers/<index>.erofs`.
///
/// Hardlinks `0o444` root-owned blobs directly (zero-copy, zero-fsync, shared
/// host page cache, and safe against concurrent eviction of the shared cache
/// directory) and omits hardlinked paths from `created_paths` so the caller
/// never `chown`s the shared root-owned inode. Using per-slot filenames also
/// gives duplicate-layer OCI images distinct disk paths for Cloud Hypervisor.
/// Falls back to unsynced CoW reflink/copy + `0o400` on cross-device or
/// legacy `0o400` blobs.
pub fn stage_erofs_layer_disks(
    layer_disks: &[PathBuf],
    engine_root: &Path,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), PodRuntimeError> {
    if layer_disks.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    if layer_disks.len() > codewire_vmm_guest_probe::erofs_layer::MAX_EROFS_LAYER_DISKS {
        return Err(PodRuntimeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many EROFS layer disks",
        )));
    }
    let image_disks_dir = ensure_private_dir(&engine_root.join("image-disks"))?;
    let layers_dir = ensure_private_dir(&image_disks_dir.join("erofs-layers"))?;
    let mut created_paths = vec![image_disks_dir, layers_dir.clone()];
    let mut staged_paths = Vec::with_capacity(layer_disks.len());
    for (idx, src_path) in layer_disks.iter().enumerate() {
        let dst_path = layers_dir.join(format!("{idx}.erofs"));
        if dst_path.exists() {
            staged_paths.push(dst_path);
            continue;
        }
        if is_sealed_shared_ro_file(src_path) && fs::hard_link(src_path, &dst_path).is_ok() {
            staged_paths.push(dst_path);
            continue;
        }
        let src = File::open(src_path)?;
        let (_target, _mode) =
            crate::fs_clone::clone_or_copy_unsynced(&src, &dst_path, |_| Ok(()))?;
        fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o400))?;
        created_paths.push(dst_path.clone());
        staged_paths.push(dst_path);
    }
    Ok((staged_paths, created_paths))
}

/// Path to `<engine_root>/vms/<POD_VM_ID>/disks/state.raw`.
pub fn metal_hosted_state_disk_path(engine_root: &Path) -> PathBuf {
    engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("disks")
        .join("state.raw")
}

/// Returns `true` if `<engine_root>/vms/<POD_VM_ID>/disks/state.raw` already
/// exists (including as a symlink). Used to fail closed before any golden
/// snapshot staging or warm-pool claim so a `stop_vm -> start_vm` resume can
/// never overwrite or delete a stopped VM's persistent workspace disk.
pub fn metal_hosted_state_disk_exists(engine_root: &Path) -> bool {
    fs::symlink_metadata(metal_hosted_state_disk_path(engine_root)).is_ok()
}

/// Stage a golden snapshot bundle into a fresh per-VM `engine_root` using CoW
/// reflink (or sparse copy fallback) for `state.raw` and `memory-ranges`.
/// Refuses (fail-closed) if `state.raw` already exists under `engine_root`.
/// Returns `(manifest, memory_clone_mode, created_paths)` where `created_paths`
/// lists every directory and file created beneath `engine_root` in parent-first
/// order so the caller can `chown` them to the VM's unprivileged `uid:gid`.
pub fn stage_golden_snapshot_into_engine_root(
    golden_dir: &Path,
    engine_root: &Path,
) -> Result<(GoldenSnapshotManifest, &'static str, Vec<PathBuf>), PodRuntimeError> {
    let manifest_bytes = fs::read(golden_dir.join(GOLDEN_MANIFEST_FILE))?;
    let manifest: GoldenSnapshotManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| PodRuntimeError::Setting("decode golden snapshot manifest"))?;
    if manifest.schema_version != GOLDEN_SNAPSHOT_SCHEMA_VERSION {
        return Err(PodRuntimeError::Setting(
            "unsupported golden snapshot schema version",
        ));
    }
    stage_golden_snapshot_with_manifest(golden_dir, engine_root, manifest)
}

/// Like [`stage_golden_snapshot_into_engine_root`], re-validating an immutable
/// [`SealedGoldenSnapshotHandle`] in `O(1)` before staging and reusing its
/// verified manifest without re-reading or re-hashing `state.json` (#8841).
pub fn stage_golden_snapshot_with_sealed_handle(
    golden_dir: &Path,
    engine_root: &Path,
    handle: &SealedGoldenSnapshotHandle,
) -> Result<(GoldenSnapshotManifest, &'static str, Vec<PathBuf>), PodRuntimeError> {
    handle.validate_unchanged(golden_dir)?;
    stage_golden_snapshot_with_manifest(golden_dir, engine_root, handle.manifest().clone())
}

fn stage_golden_snapshot_with_manifest(
    golden_dir: &Path,
    engine_root: &Path,
    manifest: GoldenSnapshotManifest,
) -> Result<(GoldenSnapshotManifest, &'static str, Vec<PathBuf>), PodRuntimeError> {
    if metal_hosted_state_disk_exists(engine_root) {
        return Err(PodRuntimeError::Setting(
            "refusing to overwrite existing VM state.raw with golden snapshot",
        ));
    }

    let vms_dir = ensure_private_dir(&engine_root.join("vms"))?;
    let vm_dir = ensure_private_dir(&vms_dir.join(POD_VM_ID.to_string()))?;
    let disks_dir = ensure_private_dir(&vm_dir.join("disks"))?;
    let checkpoints_dir = ensure_private_dir(&vm_dir.join("checkpoints"))?;
    let checkpoint_in_dir = ensure_private_dir(&checkpoints_dir.join(CHECKPOINT_IN))?;

    let mut created = vec![
        vms_dir,
        vm_dir,
        disks_dir.clone(),
        checkpoints_dir,
        checkpoint_in_dir.clone(),
    ];

    if !manifest.dm_thin_backed {
        let state_dst = disks_dir.join("state.raw");
        let state_src = File::open(golden_dir.join("disks").join("state.raw"))?;
        let (_target, _state_mode) =
            crate::fs_clone::clone_or_copy_unsynced(&state_src, &state_dst, |_| Ok(()))?;
        fs::set_permissions(&state_dst, fs::Permissions::from_mode(0o600))?;
        created.push(state_dst);

        let docker_src_path = golden_dir.join("disks").join("docker.raw");
        if docker_src_path.exists() {
            let docker_dst = disks_dir.join("docker.raw");
            let docker_src = File::open(&docker_src_path)?;
            let (_target, _docker_mode) =
                crate::fs_clone::clone_or_copy_unsynced(&docker_src, &docker_dst, |_| Ok(()))?;
            fs::set_permissions(&docker_dst, fs::Permissions::from_mode(0o600))?;
            created.push(docker_dst);
        }
    }

    let mut mem_mode = "copy";
    for name in CHECKPOINT_VMM_FILES {
        let src_path = golden_dir.join("vmm").join(name);
        let dst_path = checkpoint_in_dir.join(name);
        if name == "memory-ranges" {
            if is_sealed_shared_ro_file(&src_path) && fs::hard_link(&src_path, &dst_path).is_ok() {
                // Share the sealed `0o444` root-owned `memory-ranges` inode
                // directly for `MAP_PRIVATE` CoW restore without cloning or
                // fsync; omit from `created` so the caller never `chown`s the
                // shared golden inode (#8109).
                mem_mode = "hardlink";
                continue;
            }
            let src = File::open(&src_path)?;
            let (_target, mode) =
                crate::fs_clone::clone_or_copy_unsynced(&src, &dst_path, |_| Ok(()))?;
            mem_mode = mode.as_str();
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
        fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o400))?;
        created.push(dst_path);
    }
    for name in CHECKPOINT_VMM_OPTIONAL_FILES {
        let src_path = golden_dir.join("vmm").join(name);
        if src_path.exists() {
            let dst_path = checkpoint_in_dir.join(name);
            fs::copy(&src_path, &dst_path)?;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o400))?;
            created.push(dst_path);
        }
    }

    Ok((manifest, mem_mode, created))
}

/// Boot a warm-pool standby VM by CoW-forking (`memory_restore_mode=copyonwrite`)
/// from a verified zero-secret golden snapshot, reseeding guest CRNG/clock/boot
/// identity, attaching the platform-peer network worker, and stopping at the
/// vsock token-handover gate (~150-300 ms instead of a full cold boot).
pub async fn boot_metal_hosted_standby_from_golden_snapshot(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
    manifest: &GoldenSnapshotManifest,
) -> Result<MetalHostedStandbyVm, PodRuntimeError> {
    let t_boot = Instant::now();
    let admitted_custom = match &spec.custom_image {
        Some(custom) => Some((
            custom.image_ref.as_str(),
            admit_custom(&custom.image_disk_dir, None)?,
        )),
        None => None,
    };
    let expected_key = compute_golden_snapshot_key_for_image_with_nested_kvm(
        cfg,
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        admitted_custom
            .as_ref()
            .map(|(image_ref, disk)| (*image_ref, disk.record.build_id.as_str())),
        spec.nested_kvm,
    )?;
    if manifest.key != expected_key {
        return Err(PodRuntimeError::Setting(
            "golden snapshot key does not match standby runtime/image/shape",
        ));
    }
    if manifest.dm_thin_backed != spec.workspace_block_device.is_some() {
        return Err(PodRuntimeError::Setting(
            "golden snapshot storage backend (dm-thin vs file) does not match standby spec",
        ));
    }

    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let t_runner_init = Instant::now();
    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let state_disk_path = engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("disks")
        .join("state.raw");
    let use_direct_io = spec.workspace_block_device.is_some()
        || crate::fs_clone::state_disk_or_dir_supports_direct_io(&state_disk_path, &engine_root);
    let hotplug_volumes_dir =
        validate_vm_hotplug_volumes_dir(&engine_root, cfg.hotplug_volumes_dir.as_deref())?;
    let runner = runner
        .with_state_disk_direct(use_direct_io)
        .with_state_disk_io_uring(use_direct_io)
        .with_disk_rate_limiter(Some(
            cfg.disk_rate_limiter
                .unwrap_or_else(crate::cloud_hypervisor::DiskRateLimiter::metal_default),
        ))
        .with_hotplug_volumes_dir(hotplug_volumes_dir);
    let runner_init_ms = t_runner_init.elapsed().as_millis();

    let disk_bytes = u64::from(spec.disk_gib.max(2)) * 1024 * 1024 * 1024;
    let (workspace_image, image_source, workspace_init) = match &spec.custom_image {
        Some(custom) => (
            custom.image_ref.clone(),
            PodImageSource::OciPull,
            HostedWorkspaceInit::Auto,
        ),
        None => (
            cfg.workspace_image.clone(),
            PodImageSource::ImageDisk {
                image_disk_id: cfg.image_disk_id.clone(),
                build_id: cfg.image_disk_build_id.clone(),
            },
            HostedWorkspaceInit::Systemd,
        ),
    };
    let settings = PodSettings {
        vcpus: u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(1),
        memory_mib: spec.memory_mib.max(512),
        state_disk_bytes: disk_bytes,
        root_disk_bytes: super::settings::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
        workspace_image,
        image_source,
        platform_peers: cfg.platform_peers.clone(),
        udp_peers: Vec::new(),
        vm_state: VmState::Existing,
        egress_mode: EgressMode::Broker,
        workspace_init,
        restore_generation: None,
        runtime_image_digest: None,
        oci_pull_only: false,
        workspace_block_device: spec.workspace_block_device.clone(),
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };

    let image = match admitted_custom {
        Some((_, disk)) => oci_pull::admit_custom_image(&settings, disk)?,
        None => admit_published_image(
            &settings,
            &paths,
            &cfg.image_disk_id,
            &cfg.image_disk_build_id,
        )?,
    };

    let restore = manifest.to_sealed_restore_boot();
    let mut request = boot_request(
        &settings,
        &paths,
        &engine_root,
        &image,
        catalog,
        Some(restore),
        false,
    )?;
    request.nested_kvm = spec.nested_kvm;
    if let Some(custom) = &spec.custom_image {
        request.erofs_layer_disks = custom.erofs_layer_disks.clone();
    }

    let t_prepare = Instant::now();
    let prepared = runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await?;
    let prepare_ms = t_prepare.elapsed().as_millis();
    let log_forwarder = guest_log::forward_to(&prepared.paths().vsock_socket, tokio::io::stderr())?;
    let (running, restore_elapsed, network_worker_elapsed) = match runner
        .start_with_overlapped_network_worker_and_hosted_restore(
            prepared,
            &cfg.cw_binary,
            BOOT_TIMEOUT,
            None,
        )
        .await
    {
        Ok(res) => res,
        Err(error) => {
            log_forwarder.abort();
            return Err(error.into());
        }
    };

    eprintln!(
        "metal-hosted-timing: phase=standby-from-golden vcpus={} memory_mib={} disk_gib={} runner_init_ms={} prepare_ms={} restore_ms={} network_worker_ms={} standby_total_ms={}",
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        runner_init_ms,
        prepare_ms,
        restore_elapsed.as_millis(),
        network_worker_elapsed.as_millis(),
        t_boot.elapsed().as_millis(),
    );

    let supports_inline_state_disk_resize = runner.initramfs_supports_inline_state_disk_resize();

    Ok(MetalHostedStandbyVm {
        running,
        log_forwarder,
        prebooted_claim_uid: manifest.prebooted_claim_uid.clone(),
        supports_inline_state_disk_resize,
        boot: sleep::MetalVmBootContext {
            runner: Some(runner),
            engine_root,
            settings,
            image,
            runtime_root: cfg.runtime_root.clone(),
        },
    })
}

/// Restore a fresh hosted guest VM from a staged pre-handover golden snapshot
/// (`cloud-hypervisor --restore ... memory_restore_mode=copyonwrite,resume=true`),
/// reseed guest RNG + step wall clock + rotate boot identity + rekey network
/// agent, attach the host network worker, and hand over tenant settings/tokens
/// so `systemd` + `cw-daemon` boot fresh with zero shared tenant state.
pub async fn boot_metal_hosted_from_golden_snapshot(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
    manifest: &GoldenSnapshotManifest,
) -> Result<MetalHostedVm, PodRuntimeError> {
    boot_metal_hosted_from_golden_snapshot_with_records(cfg, spec, manifest, default_record_sink())
        .await
}

/// Like [`boot_metal_hosted_from_golden_snapshot`], routing host-observed
/// pause and hibernate record lines to `record_sink`.
pub async fn boot_metal_hosted_from_golden_snapshot_with_records(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
    manifest: &GoldenSnapshotManifest,
    record_sink: MetalRecordSink,
) -> Result<MetalHostedVm, PodRuntimeError> {
    let t_boot = Instant::now();
    let admitted_custom = match &spec.custom_image {
        Some(custom) => Some((
            custom.image_ref.as_str(),
            admit_custom(&custom.image_disk_dir, None)?,
        )),
        None => None,
    };
    let expected_key = compute_golden_snapshot_key_for_image_with_nested_kvm(
        cfg,
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        admitted_custom
            .as_ref()
            .map(|(image_ref, disk)| (*image_ref, disk.record.build_id.as_str())),
        spec.nested_kvm,
    )?;
    if manifest.key != expected_key {
        return Err(PodRuntimeError::Setting(
            "golden snapshot key does not match current runtime/image/shape",
        ));
    }
    if manifest.dm_thin_backed != spec.workspace_block_device.is_some() {
        return Err(PodRuntimeError::Setting(
            "golden snapshot storage backend (dm-thin vs file) does not match restore spec",
        ));
    }
    if let Some(expected_uid) = manifest.prebooted_claim_uid.as_deref()
        && spec.inline_binding.is_none()
        && spec.claim_uid != expected_uid
    {
        return Err(PodRuntimeError::Setting(
            "prebooted standby claim_uid mismatch",
        ));
    }
    // Golden restore hotplugs persistent volumes via `vm.add-disk` +
    // `HostedMessage::AttachVolumes` after restore handover completes, so
    // non-prebooted restore settings must not ask guest PID 1 to wait for
    // `CWVOL*` disks before they have been hotplugged.
    let restore_settings = if manifest.prebooted_claim_uid.is_none() {
        Some(build_hosted_settings_for_claim_uid(
            cfg,
            &spec.claim_uid,
            false,
            &[],
        )?)
    } else {
        None
    };
    let tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
        inline_binding: spec.inline_binding.clone().map(Box::new),
        target_state_disk_bytes: None,
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("metal hosted daemon tokens"))?;

    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let t_runner_init = Instant::now();
    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        cfg.use_wirevm,
    )
    .await?;
    let state_disk_path = engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("disks")
        .join("state.raw");
    let use_direct_io = spec.workspace_block_device.is_some()
        || crate::fs_clone::state_disk_or_dir_supports_direct_io(&state_disk_path, &engine_root);
    let hotplug_volumes_dir =
        validate_vm_hotplug_volumes_dir(&engine_root, cfg.hotplug_volumes_dir.as_deref())?;
    let runner = runner
        .with_state_disk_direct(use_direct_io)
        .with_state_disk_io_uring(use_direct_io)
        .with_disk_rate_limiter(Some(
            cfg.disk_rate_limiter
                .unwrap_or_else(crate::cloud_hypervisor::DiskRateLimiter::metal_default),
        ))
        .with_hotplug_volumes_dir(hotplug_volumes_dir);
    let runner_init_ms = t_runner_init.elapsed().as_millis();

    let disk_bytes = u64::from(spec.disk_gib.max(2)) * 1024 * 1024 * 1024;
    let (workspace_image, image_source, workspace_init) = match &spec.custom_image {
        Some(custom) => (
            custom.image_ref.clone(),
            PodImageSource::OciPull,
            HostedWorkspaceInit::Auto,
        ),
        None => (
            cfg.workspace_image.clone(),
            PodImageSource::ImageDisk {
                image_disk_id: cfg.image_disk_id.clone(),
                build_id: cfg.image_disk_build_id.clone(),
            },
            HostedWorkspaceInit::Systemd,
        ),
    };
    let settings = PodSettings {
        vcpus: u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(1),
        memory_mib: spec.memory_mib.max(512),
        state_disk_bytes: disk_bytes,
        root_disk_bytes: super::settings::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
        workspace_image,
        image_source,
        platform_peers: cfg.platform_peers.clone(),
        udp_peers: Vec::new(),
        vm_state: VmState::Existing,
        egress_mode: EgressMode::Broker,
        workspace_init,
        restore_generation: None,
        runtime_image_digest: None,
        oci_pull_only: false,
        workspace_block_device: spec.workspace_block_device.clone(),
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };

    let image = match admitted_custom {
        Some((_, disk)) => oci_pull::admit_custom_image(&settings, disk)?,
        None => admit_published_image(
            &settings,
            &paths,
            &cfg.image_disk_id,
            &cfg.image_disk_build_id,
        )?,
    };

    let restore = manifest.to_sealed_restore_boot();
    let mut request = boot_request(
        &settings,
        &paths,
        &engine_root,
        &image,
        catalog,
        Some(restore),
        false,
    )?;
    request.nested_kvm = spec.nested_kvm;
    if let Some(custom) = &spec.custom_image {
        request.erofs_layer_disks = custom.erofs_layer_disks.clone();
    }

    let t_prepare = Instant::now();
    let prepared = runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await?;
    let prepare_ms = t_prepare.elapsed().as_millis();
    let prepare_timings = prepared.prepare_timings();
    let log_forwarder = guest_log::forward_to(&prepared.paths().vsock_socket, tokio::io::stderr())?;
    let handover = crate::runner::HostedRestoreHandover {
        settings: restore_settings,
        tokens: tokens.clone(),
        pre_handover_settings: true,
    };
    let (mut running, restore_elapsed, network_worker_elapsed) = match runner
        .start_with_overlapped_network_worker_and_hosted_restore(
            prepared,
            &cfg.cw_binary,
            BOOT_TIMEOUT,
            Some(handover),
        )
        .await
    {
        Ok(res) => res,
        Err(error) => {
            log_forwarder.abort();
            return Err(error.into());
        }
    };
    let restore_ms = restore_elapsed.as_millis();
    let network_worker_ms = network_worker_elapsed.as_millis();
    if !spec.extra_volumes.is_empty()
        && let Err(error) = hotplug_attach_extra_volumes(
            &running,
            cfg,
            &engine_root,
            &spec.extra_volumes,
            settings.vcpus,
            true,
        )
        .await
    {
        log_forwarder.abort();
        let _ = running.stop().await;
        return Err(error);
    }
    let report = running.restore_report();
    let (admit_ms, vmm_ms, resume_ms, thaw_ms) = report
        .as_ref()
        .map(|report| {
            (
                report.admit.as_millis(),
                report.vmm.as_millis(),
                report.resume.as_millis(),
                report.thaw.as_millis(),
            )
        })
        .unwrap_or((0, 0, 0, 0));
    let tokens_ack = report.and_then(|r| r.tokens_ack).unwrap_or_default();

    let boot = sleep::MetalVmBootContext {
        runner: Some(runner),
        engine_root,
        settings,
        image,
        runtime_root: cfg.runtime_root.clone(),
    };
    let sleep = match sleep::MetalSleepControl::attach(
        &running,
        tokens,
        boot,
        std::sync::Arc::new(hibernate::HibernateControl::normal()),
        record_sink,
    ) {
        Ok(sleep) => sleep,
        Err(error) => {
            log_forwarder.abort();
            let _ = running.stop().await;
            return Err(error);
        }
    };
    let refusals = Mutex::new(egress_signal::RefusalSignal::with_vm_id(
        running.generation(),
        spec.vm_id.clone(),
        Instant::now(),
    ));
    let vm = MetalHostedVm {
        running,
        guest_log_task: Some(log_forwarder.into_task()),
        sleep,
        refusals,
        tokens_ack,
    };

    eprintln!(
        "metal-hosted-timing: phase=golden-restore vm_id={} key={} post_systemd={} inline_bound={} runner_init_ms={} prepare_ms={} prepare_preflight_ms={} prepare_admit_restore_ms={} prepare_runtime_disks_ms={} prepare_state_disks_ms={} prepare_seed_diag_ms={} prepare_pvh_ms={} prepare_cmd_ms={} admit_ms={} restore_ms={} vmm_ms={} resume_ms={} thaw_ms={} network_worker_ms={} restore_total_ms={}",
        spec.vm_id,
        &manifest.key[..12.min(manifest.key.len())],
        manifest.prebooted_claim_uid.is_some(),
        vm.tokens_ack.inline_bound,
        runner_init_ms,
        prepare_ms,
        prepare_timings.preflight_and_abi.as_millis(),
        prepare_timings.admit_restore.as_millis(),
        prepare_timings.runtime_disks.as_millis(),
        prepare_timings.state_disks.as_millis(),
        prepare_timings.seed_and_diag.as_millis(),
        prepare_timings.pvh_kernel.as_millis(),
        prepare_timings.command_build.as_millis(),
        admit_ms,
        restore_ms,
        vmm_ms,
        resume_ms,
        thaw_ms,
        network_worker_ms,
        t_boot.elapsed().as_millis(),
    );

    Ok(vm)
}

/// Remove any stale golden snapshot directories (keys not in `keep_keys`) and
/// abandoned `.tmp-*` staging directories under `golden_root`.
pub fn prune_stale_golden_snapshots(
    golden_root: &Path,
    keep_keys: &BTreeSet<String>,
) -> Result<usize, PodRuntimeError> {
    let entries = match fs::read_dir(golden_root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if keep_keys.contains(name) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
            removed += 1;
        } else {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config(hosted_env: BTreeMap<String, String>) -> MetalHostedGuestConfig {
        MetalHostedGuestConfig {
            runtime_root: PathBuf::from("/opt/codewire/runtime/runtime"),
            cw_binary: PathBuf::from("/opt/codewire/runtime/cw"),
            image_disk_dir: PathBuf::from("/image"),
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            image_disk_id: "img-test".to_owned(),
            image_disk_build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            platform_peers: vec![],
            binding_tls_roots_dir: PathBuf::from("/nonexistent/binding-roots"),
            hosted_env,
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        }
    }

    fn sample_spec() -> MetalHostedVmSpec {
        MetalHostedVmSpec {
            engine_root: PathBuf::from("/var/lib/cw-metal-worker/r/0"),
            vm_id: "sandbox-test".to_owned(),
            claim_uid: "11111111-2222-3333-4444-555555555555".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
            daemon_token: "cwmv2.daemon.payload.sig".to_owned(),
            egress_token: "cwmv2.egress.payload.sig".to_owned(),
            custom_image: None,
            restore_generation: None,
            inline_binding: None,
            workspace_block_device: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            pre_resized_state_disk: false,
        }
    }

    #[test]
    fn build_hosted_settings_passes_validation_with_standard_env() {
        let mut env = BTreeMap::new();
        for (k, v) in [
            (
                "CODEWIRE_WORKSPACE_BINDING_URL",
                "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087",
            ),
            ("CODEWIRE_WORKSPACE_BINDING_ADDR", "10.44.173.213:8087"),
            ("CODEWIRE_EGRESS_STREAM_ADDR", "10.44.76.238:8089"),
            ("CODEWIRE_API_ADDR", "10.44.0.44:443"),
            ("CODEWIRE_DERP_ADDR", "derp.example.test=10.44.247.174:8443"),
            ("CODEWIRE_CLUSTER_DNS_IP", "10.44.0.10"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
        let settings = build_hosted_settings(&sample_config(env), &sample_spec())
            .expect("standard hosted env must validate");
        assert_eq!(
            settings
                .environment
                .get("CODEWIRE_POD_UID")
                .map(String::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert!(!settings.environment.contains_key("CODEWIRE_POD_NAME"));
    }

    #[test]
    fn build_hosted_settings_rejects_disallowed_env_name() {
        let mut env = BTreeMap::new();
        env.insert("CODEWIRE_POD_NAME".to_owned(), "sandbox-test".to_owned());
        let err = build_hosted_settings(&sample_config(env), &sample_spec())
            .expect_err("unknown env var must fail validation");
        assert!(err.to_string().contains("metal hosted daemon settings"));
    }

    #[test]
    fn oci_mirror_addr_stays_out_of_hosted_settings_and_resolves_for_phase1() {
        let mut cfg = sample_config(BTreeMap::from([(
            "CODEWIRE_EGRESS_STREAM_ADDR".to_owned(),
            "10.44.76.238:8089".to_owned(),
        )]));
        cfg.oci_mirror_addr = Some("10.44.0.50:5000".to_owned());

        let settings = build_hosted_settings(&cfg, &sample_spec())
            .expect("hosted settings must validate when oci_mirror_addr is set");
        assert!(
            !settings
                .environment
                .contains_key(codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV)
        );
        assert!(
            !settings
                .environment
                .contains_key("CODEWIRE_POD_RUNTIME_OCI_MIRROR_ADDR")
        );

        let resolved = resolve_metal_oci_mirror_addr(&cfg)
            .expect("valid mirror address must resolve")
            .expect("mirror address must be present");
        assert_eq!(resolved, "10.44.0.50:5000".parse::<SocketAddrV4>().unwrap());

        for bad in [
            "127.0.0.1:5000",
            "http://10.44.0.50:5000",
            "mirror.svc:5000",
        ] {
            let mut invalid = cfg.clone();
            invalid.oci_mirror_addr = Some(bad.to_owned());
            assert!(
                resolve_metal_oci_mirror_addr(&invalid).is_err(),
                "invalid mirror {bad:?} must be rejected"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seed_empty_state_disk_from_template_clones_and_preserves_existing() {
        if crate::host::e2fsprogs("mkfs.ext4").is_none() {
            return;
        }
        use std::os::unix::fs::MetadataExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let templates = tmp.path().join("templates");
        let engine_a = ensure_private_dir(&tmp.path().join("a")).expect("engine a");
        let engine_b = ensure_private_dir(&tmp.path().join("b")).expect("engine b");

        let (disk_a, mode_a) = seed_empty_state_disk_from_template(&templates, &engine_a, 2)
            .expect("seed a")
            .expect("created a");
        assert!(matches!(mode_a, "reflink" | "copy"));
        assert_eq!(
            std::fs::metadata(&disk_a).expect("meta a").len(),
            2 * 1024 * 1024 * 1024
                + crate::state::DEFAULT_DOCKER_DISK_BYTES
                + super::super::settings::DEFAULT_ROOT_DISK_BYTES
        );
        let sb_a =
            crate::state::read_ext4_superblock(&std::fs::File::open(&disk_a).unwrap(), &disk_a)
                .expect("read seeded ext4 superblock");
        assert!(sb_a.verity, "seeded state disk must enable fs-verity");
        assert!(
            sb_a.fast_commit,
            "seeded state disk must enable ext4 fast_commit"
        );
        assert!(
            templates.join("unified-docker-fc-2g").is_dir(),
            "template directory must use versioned fast_commit key"
        );

        // Second call on same engine root must preserve existing disk.
        assert!(
            seed_empty_state_disk_from_template(&templates, &engine_a, 2)
                .expect("reseed a")
                .is_none()
        );

        // Seeding a second VM reuses the template and produces a distinct inode.
        let (disk_b, mode_b) = seed_empty_state_disk_from_template(&templates, &engine_b, 2)
            .expect("seed b")
            .expect("created b");
        assert!(matches!(mode_b, "reflink" | "copy"));
        assert_ne!(
            std::fs::metadata(&disk_a).expect("meta a").ino(),
            std::fs::metadata(&disk_b).expect("meta b").ino()
        );
    }

    #[test]
    fn compute_golden_snapshot_key_is_deterministic_and_invalidates_on_any_input_change() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_root = dir.path().join("runtime");
        fs::create_dir_all(&runtime_root).unwrap();
        fs::write(
            runtime_root.join("artifacts.lock"),
            b"kernel=aaa\ninitramfs=bbb\n",
        )
        .unwrap();
        fs::write(
            runtime_root.join("cw-runtime.lock.json"),
            b"{\"gen\":\"1\"}",
        )
        .unwrap();

        let mut cfg = sample_config(BTreeMap::new());
        cfg.runtime_root = runtime_root.clone();

        let k1 = compute_golden_snapshot_key(&cfg, 1, 1024, 120).unwrap();
        let k2 = compute_golden_snapshot_key(&cfg, 1, 1024, 120).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 64);

        // Changing VM shape changes the key.
        assert_ne!(k1, compute_golden_snapshot_key(&cfg, 2, 1024, 120).unwrap());
        assert_ne!(k1, compute_golden_snapshot_key(&cfg, 1, 2048, 120).unwrap());
        assert_ne!(k1, compute_golden_snapshot_key(&cfg, 1, 1024, 60).unwrap());

        // nested_kvm = false matches the default key; nested_kvm = true produces
        // a strictly disjoint key so nested=on and nested=off snapshots never mix.
        assert_eq!(
            k1,
            compute_golden_snapshot_key_for_image_with_nested_kvm(&cfg, 1, 1024, 120, None, false)
                .unwrap()
        );
        let k_nested =
            compute_golden_snapshot_key_for_image_with_nested_kvm(&cfg, 1, 1024, 120, None, true)
                .unwrap();
        assert_ne!(k1, k_nested);
        assert_eq!(k_nested.len(), 64);

        // Changing image disk build or ref changes the key.
        let mut cfg_build = cfg.clone();
        cfg_build.image_disk_build_id = "fedcba9876543210fedcba9876543210".to_owned();
        assert_ne!(
            k1,
            compute_golden_snapshot_key(&cfg_build, 1, 1024, 120).unwrap()
        );

        let mut cfg_img = cfg.clone();
        cfg_img.workspace_image = "registry.example.test/codewire/workspace:v2".to_owned();
        assert_ne!(
            k1,
            compute_golden_snapshot_key(&cfg_img, 1, 1024, 120).unwrap()
        );

        // Changing artifacts.lock (kernel/initramfs/VMM) changes the key.
        fs::write(
            runtime_root.join("artifacts.lock"),
            b"kernel=ccc\ninitramfs=bbb\n",
        )
        .unwrap();
        let k_kernel = compute_golden_snapshot_key(&cfg, 1, 1024, 120).unwrap();
        assert_ne!(k1, k_kernel);

        // Changing cw-runtime.lock.json changes the key.
        fs::write(
            runtime_root.join("cw-runtime.lock.json"),
            b"{\"gen\":\"2\"}",
        )
        .unwrap();
        assert_ne!(
            k_kernel,
            compute_golden_snapshot_key(&cfg, 1, 1024, 120).unwrap()
        );
    }

    #[test]
    fn stage_and_prune_golden_snapshot_sets_permissions_and_cleans_stale_keys() {
        let dir = tempfile::tempdir().unwrap();
        let golden_root = dir.path().join("golden");
        let active_key = "a".repeat(64);
        let stale_key = "b".repeat(64);
        let active_dir = golden_root.join(&active_key);
        fs::create_dir_all(active_dir.join("vmm")).unwrap();
        fs::create_dir_all(active_dir.join("disks")).unwrap();
        fs::create_dir_all(golden_root.join(&stale_key)).unwrap();
        fs::create_dir_all(golden_root.join(".tmp-abandoned")).unwrap();

        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: active_key.clone(),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: POD_VM_ID,
            source_generation: 1,
            config_sha256: "c".repeat(64),
            state_sha256: "d".repeat(64),
            memory_bytes: 4096,
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: Some("f".repeat(64)),
            daemon_vsock_port: 7777,
            image_disk: Some(CheckpointImageDisk {
                image_disk_id: "1".repeat(64),
                build_id: "2".repeat(32),
            }),
            prebooted_claim_uid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            dm_thin_backed: false,
            state_bytes: Some(2),
        };
        fs::write(
            active_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(active_dir.join("vmm/config.json"), b"{}").unwrap();
        fs::write(active_dir.join("vmm/state.json"), b"{}").unwrap();
        fs::write(active_dir.join("vmm/memory-ranges"), vec![0x5a_u8; 4096]).unwrap();
        fs::write(active_dir.join("disks/state.raw"), vec![0x00_u8; 4096]).unwrap();

        let engine_root = dir.path().join("engine");
        fs::create_dir_all(&engine_root).unwrap();
        let (staged, _mode, created) =
            stage_golden_snapshot_into_engine_root(&active_dir, &engine_root).unwrap();
        assert_eq!(staged, manifest);
        assert_eq!(staged.to_restore_boot().source_generation, 1);
        assert!(!created.is_empty());

        let vm_dir = engine_root.join("vms").join(POD_VM_ID.to_string());
        let state_mode = fs::metadata(vm_dir.join("disks/state.raw"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o600);
        for name in CHECKPOINT_VMM_FILES {
            let mode = fs::metadata(vm_dir.join("checkpoints").join(CHECKPOINT_IN).join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }

        let keep = BTreeSet::from([active_key.clone()]);
        let removed = prune_stale_golden_snapshots(&golden_root, &keep).unwrap();
        assert_eq!(removed, 2);
        assert!(active_dir.exists());
        assert!(!golden_root.join(&stale_key).exists());
        assert!(!golden_root.join(".tmp-abandoned").exists());
    }

    #[test]
    fn stage_golden_snapshot_refuses_to_overwrite_existing_state_disk() {
        let dir = tempfile::tempdir().unwrap();
        let golden_dir = dir.path().join("golden/key");
        fs::create_dir_all(golden_dir.join("vmm")).unwrap();
        fs::create_dir_all(golden_dir.join("disks")).unwrap();
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: POD_VM_ID,
            source_generation: 1,
            config_sha256: "c".repeat(64),
            state_sha256: "d".repeat(64),
            memory_bytes: 4096,
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: Some("f".repeat(64)),
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: None,
            dm_thin_backed: false,
            state_bytes: Some(2),
        };
        fs::write(
            golden_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(golden_dir.join("vmm/config.json"), b"{}").unwrap();
        fs::write(golden_dir.join("vmm/state.json"), b"{}").unwrap();
        fs::write(golden_dir.join("vmm/memory-ranges"), vec![0x5a_u8; 4096]).unwrap();
        fs::write(golden_dir.join("disks/state.raw"), b"empty-golden-template").unwrap();

        let engine_root = dir.path().join("engine");
        let state_path = engine_root
            .join("vms")
            .join(POD_VM_ID.to_string())
            .join("disks")
            .join("state.raw");
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        let sentinel = b"tenant-persisted-workspace-data";
        fs::write(&state_path, sentinel).unwrap();
        assert!(metal_hosted_state_disk_exists(&engine_root));

        let err = stage_golden_snapshot_into_engine_root(&golden_dir, &engine_root)
            .expect_err("must refuse overwriting an existing state.raw");
        assert!(
            err.to_string()
                .contains("refusing to overwrite existing VM state.raw")
        );
        assert_eq!(fs::read(&state_path).unwrap(), sentinel);
    }

    #[test]
    fn stage_dm_thin_backed_golden_snapshot_stages_vmm_without_state_raw() {
        let dir = tempfile::tempdir().unwrap();
        let golden_dir = dir.path().join("golden/dmthin");
        fs::create_dir_all(golden_dir.join("vmm")).unwrap();
        fs::create_dir_all(golden_dir.join("disks")).unwrap();
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
            workspace_image: "docker.io/library/ubuntu:24.04".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: POD_VM_ID,
            source_generation: 1,
            config_sha256: "c".repeat(64),
            state_sha256: "d".repeat(64),
            memory_bytes: 4096,
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: Some("f".repeat(64)),
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            dm_thin_backed: true,
            state_bytes: Some(2),
        };
        fs::write(
            golden_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(golden_dir.join("vmm/config.json"), b"{}").unwrap();
        fs::write(golden_dir.join("vmm/state.json"), b"{}").unwrap();
        fs::write(golden_dir.join("vmm/memory-ranges"), vec![0x5a_u8; 4096]).unwrap();

        let engine_root = dir.path().join("engine");
        fs::create_dir_all(&engine_root).unwrap();
        let (staged, _mode, _created) =
            stage_golden_snapshot_into_engine_root(&golden_dir, &engine_root).unwrap();
        assert!(staged.dm_thin_backed);
        assert!(!metal_hosted_state_disk_exists(&engine_root));
        assert!(
            engine_root
                .join("vms")
                .join(POD_VM_ID.to_string())
                .join("checkpoints")
                .join(CHECKPOINT_IN)
                .join("memory-ranges")
                .is_file()
        );
    }

    #[test]
    fn stage_sealed_ro_image_and_memory_ranges_hardlink_directly_without_cloning_or_chown_list() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let oci_cache = dir.path().join("oci-cache");
        fs::create_dir_all(&oci_cache).unwrap();
        let src_image = oci_cache.join("image.raw");
        let src_record = oci_cache.join("record.json");
        fs::write(&src_image, vec![0x11_u8; 4096]).unwrap();
        fs::write(&src_record, b"{}").unwrap();
        fs::set_permissions(&src_image, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&src_record, fs::Permissions::from_mode(0o444)).unwrap();

        let engine_root = dir.path().join("engine");
        fs::create_dir_all(&engine_root).unwrap();
        let (custom_dir, created_oci) =
            stage_custom_oci_image_disk(&oci_cache, &engine_root).unwrap();
        let dst_image = custom_dir.join("image.raw");
        let dst_record = custom_dir.join("record.json");
        assert_eq!(
            fs::metadata(&src_image).unwrap().ino(),
            fs::metadata(&dst_image).unwrap().ino(),
            "sealed 0o444 image.raw must be hardlinked directly without cloning"
        );
        assert_eq!(fs::metadata(&dst_image).unwrap().nlink(), 2);
        assert!(
            !created_oci.contains(&dst_image) && !created_oci.contains(&dst_record),
            "hardlinked shared RO files must not be returned for per-VM chown"
        );

        // Symlinked cache_dir must be refused fail-closed via O_NOFOLLOW.
        let symlink_cache = dir.path().join("oci-cache-link");
        std::os::unix::fs::symlink(&oci_cache, &symlink_cache).unwrap();
        let engine_root_sym = dir.path().join("engine-sym");
        fs::create_dir_all(&engine_root_sym).unwrap();
        assert!(
            stage_custom_oci_image_disk(&symlink_cache, &engine_root_sym).is_err(),
            "symlinked OCI cache_dir must be rejected"
        );

        // Verify per-VM EROFS layer staging hardlinks sealed 0o444 blobs,
        // gives duplicate layers distinct slot paths, survives cache eviction,
        // and enforces the 8-layer cap.
        let erofs_cache = dir.path().join("erofs-layer-cache");
        fs::create_dir_all(&erofs_cache).unwrap();
        let layer_a = erofs_cache.join(format!("{}.erofs", "a".repeat(64)));
        let layer_b = erofs_cache.join(format!("{}.erofs", "b".repeat(64)));
        fs::write(&layer_a, vec![0xaa_u8; 4096]).unwrap();
        fs::write(&layer_b, vec![0xbb_u8; 4096]).unwrap();
        fs::set_permissions(&layer_a, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&layer_b, fs::Permissions::from_mode(0o444)).unwrap();

        let (staged_layers, created_layers) = stage_erofs_layer_disks(
            &[layer_a.clone(), layer_b.clone(), layer_a.clone()],
            &engine_root,
        )
        .unwrap();
        assert_eq!(staged_layers.len(), 3);
        assert_ne!(staged_layers[0], staged_layers[2]);
        assert_eq!(
            fs::metadata(&layer_a).unwrap().ino(),
            fs::metadata(&staged_layers[0]).unwrap().ino()
        );
        assert_eq!(
            fs::metadata(&layer_a).unwrap().ino(),
            fs::metadata(&staged_layers[2]).unwrap().ino()
        );
        assert_eq!(fs::metadata(&layer_a).unwrap().nlink(), 3);
        assert!(
            staged_layers.iter().all(|p| !created_layers.contains(p)),
            "hardlinked shared RO EROFS layers must not be returned for per-VM chown"
        );
        // Unlinking from shared cache while staged leaves VM hardlinks intact.
        fs::remove_file(&layer_a).unwrap();
        assert_eq!(fs::read(&staged_layers[0]).unwrap(), vec![0xaa_u8; 4096]);
        assert_eq!(fs::read(&staged_layers[2]).unwrap(), vec![0xaa_u8; 4096]);
        // Exceeding MAX_EROFS_LAYER_DISKS is rejected.
        let nine_layers = vec![layer_b; 9];
        assert!(stage_erofs_layer_disks(&nine_layers, &engine_root).is_err());

        let golden_dir = dir.path().join("golden");
        fs::create_dir_all(golden_dir.join("vmm")).unwrap();
        fs::create_dir_all(golden_dir.join("disks")).unwrap();
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
            workspace_image: "docker.io/library/ubuntu:24.04".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: POD_VM_ID,
            source_generation: 1,
            config_sha256: "c".repeat(64),
            state_sha256: "d".repeat(64),
            memory_bytes: 4096,
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: Some("f".repeat(64)),
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: None,
            dm_thin_backed: true,
            state_bytes: Some(2),
        };
        fs::write(
            golden_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(golden_dir.join("vmm/config.json"), b"{}").unwrap();
        fs::write(golden_dir.join("vmm/state.json"), b"{}").unwrap();
        let src_mem = golden_dir.join("vmm/memory-ranges");
        fs::write(&src_mem, vec![0x5a_u8; 4096]).unwrap();
        fs::set_permissions(&src_mem, fs::Permissions::from_mode(0o444)).unwrap();

        let (_staged, mem_mode, created_golden) =
            stage_golden_snapshot_into_engine_root(&golden_dir, &engine_root).unwrap();
        let dst_mem = engine_root
            .join("vms")
            .join(POD_VM_ID.to_string())
            .join("checkpoints")
            .join(CHECKPOINT_IN)
            .join("memory-ranges");
        assert_eq!(mem_mode, "hardlink");
        assert_eq!(
            fs::metadata(&src_mem).unwrap().ino(),
            fs::metadata(&dst_mem).unwrap().ino(),
            "sealed 0o444 memory-ranges must be hardlinked directly for MAP_PRIVATE sharing"
        );
        assert!(
            !created_golden.contains(&dst_mem),
            "hardlinked shared memory-ranges must not be returned for per-VM chown"
        );

        // Hardened O_NOFOLLOW + exact 0o444 admission rejects symlinks,
        // writable 0o644, and executable 0o555 files.
        let sym_img = dir.path().join("sym-image.raw");
        std::os::unix::fs::symlink(&src_image, &sym_img).unwrap();
        assert!(!is_sealed_shared_ro_file(&sym_img));
        let exec_img = dir.path().join("exec-image.raw");
        fs::write(&exec_img, b"x").unwrap();
        fs::set_permissions(&exec_img, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(!is_sealed_shared_ro_file(&exec_img));
        let rw_img = dir.path().join("rw-image.raw");
        fs::write(&rw_img, b"x").unwrap();
        fs::set_permissions(&rw_img, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_sealed_shared_ro_file(&rw_img));
    }

    #[tokio::test]
    async fn boot_metal_hosted_vm_preserves_restore_artifacts_for_nested_kvm_and_clears_on_cold_boot()
     {
        let dir = tempfile::tempdir().unwrap();
        let runtime_root = dir.path().join("missing-runtime");
        let mut cfg = sample_config(BTreeMap::new());
        cfg.runtime_root = runtime_root;

        let stage_artifacts = |engine_root: &Path| {
            let snap_dir = engine_root.join("snapshot-checkpoint");
            fs::create_dir_all(&snap_dir).unwrap();
            fs::write(snap_dir.join("record.json"), b"{\"restore_generation\":7}").unwrap();
            fs::write(snap_dir.join("generation"), b"7\n").unwrap();
            let vmm_snap = engine_root
                .join("vms")
                .join(POD_VM_ID.to_string())
                .join("checkpoints")
                .join("snapshot");
            fs::create_dir_all(&vmm_snap).unwrap();
            fs::write(vmm_snap.join("config.json"), b"{}").unwrap();
        };

        // 1. nested_kvm=true with restore_generation=Some(7) takes the restore path
        // and MUST NOT wipe staged restore artifacts before try_restore_metal_hosted_hibernate.
        let nested_restore_root = dir.path().join("nested-restore");
        stage_artifacts(&nested_restore_root);
        let mut nested_restore_spec = sample_spec();
        nested_restore_spec.engine_root = nested_restore_root.clone();
        nested_restore_spec.nested_kvm = true;
        nested_restore_spec.restore_generation = Some(7);
        assert!(
            boot_metal_hosted_vm_with_records(&cfg, &nested_restore_spec, default_record_sink())
                .await
                .is_err()
        );
        assert!(
            nested_restore_root
                .join("snapshot-checkpoint/record.json")
                .is_file(),
            "nested_kvm=true restore must enter live restore path without wiping restore artifacts"
        );

        // 2. nested_kvm=false with restore_generation=Some(7) behaves identically.
        let std_restore_root = dir.path().join("std-restore");
        stage_artifacts(&std_restore_root);
        let mut std_restore_spec = sample_spec();
        std_restore_spec.engine_root = std_restore_root.clone();
        std_restore_spec.nested_kvm = false;
        std_restore_spec.restore_generation = Some(7);
        assert!(
            boot_metal_hosted_vm_with_records(&cfg, &std_restore_spec, default_record_sink())
                .await
                .is_err()
        );
        assert!(
            std_restore_root
                .join("snapshot-checkpoint/record.json")
                .is_file(),
            "nested_kvm=false restore must enter live restore path without wiping restore artifacts"
        );

        // 3. Cold boot (restore_generation=None) still clears stale restore artifacts
        // for both nested_kvm=true and nested_kvm=false.
        for (name, nested_kvm) in [("nested-cold", true), ("std-cold", false)] {
            let cold_root = dir.path().join(name);
            stage_artifacts(&cold_root);
            let mut cold_spec = sample_spec();
            cold_spec.engine_root = cold_root.clone();
            cold_spec.nested_kvm = nested_kvm;
            cold_spec.restore_generation = None;
            assert!(
                boot_metal_hosted_vm_with_records(&cfg, &cold_spec, default_record_sink())
                    .await
                    .is_err()
            );
            assert!(
                !cold_root.join("snapshot-checkpoint").exists(),
                "cold boot (nested_kvm={nested_kvm}) must clear stale snapshot-checkpoint artifacts"
            );
        }
    }

    #[test]
    fn cold_boot_hosted_settings_forward_inline_binding_pubkey_without_preboot_flag() {
        let dir = tempfile::tempdir().unwrap();
        let pubkey = "c".repeat(64);
        let mut cfg = MetalHostedGuestConfig {
            runtime_root: dir.path().join("runtime"),
            image_disk_dir: dir.path().join("image-disk"),
            image_disk_id: "img".to_owned(),
            image_disk_build_id: "build".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace@sha256:0000".to_owned(),
            binding_tls_roots_dir: dir.path().join("missing-roots"),
            cw_binary: PathBuf::from("/bin/true"),
            hosted_env: BTreeMap::new(),
            platform_peers: Vec::new(),
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            disk_rate_limiter: None,
            inline_binding_pubkey: Some(pubkey.clone()),
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let spec = MetalHostedVmSpec {
            engine_root: dir.path().join("engine"),
            vm_id: "vm-cold-inline".to_owned(),
            claim_uid: "11111111-1111-1111-1111-111111111111".to_owned(),
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            custom_image: None,
            restore_generation: None,
            inline_binding: None,
            workspace_block_device: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            pre_resized_state_disk: false,
        };

        let cold = build_hosted_settings(&cfg, &spec).expect("build cold-boot hosted settings");
        assert!(!cold.preboot_without_tokens);
        assert_eq!(
            cold.environment
                .get(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
                .map(String::as_str),
            Some(pubkey.as_str())
        );
        assert!(
            !cold
                .environment
                .contains_key(codewire_daemon_proto::PREBOOT_STANDBY_ENV)
        );

        cfg.inline_binding_pubkey = None;
        let without_pubkey = build_hosted_settings(&cfg, &spec).expect("build without pubkey");
        assert!(
            !without_pubkey
                .environment
                .contains_key(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
        );
    }

    #[test]
    fn golden_restore_settings_omit_volume_mounts_until_hotplug_while_cold_boot_includes_them() {
        let cfg = sample_config(BTreeMap::new());
        let mut spec = sample_spec();
        spec.extra_volumes = vec![crate::cloud_hypervisor::ExtraVolumeDisk {
            path: PathBuf::from("/var/lib/cw-metal-worker/volumes/vol-1.raw"),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct: true,
        }];

        let cold_settings = build_hosted_settings(&cfg, &spec).expect("cold boot settings");
        assert_eq!(cold_settings.volume_mounts.len(), 1);
        assert_eq!(cold_settings.volume_mounts[0].serial, "CWVOL0");
        assert_eq!(cold_settings.volume_mounts[0].mount_path, "/mnt/data");

        let golden_restore_settings =
            build_hosted_settings_for_claim_uid(&cfg, &spec.claim_uid, false, &[])
                .expect("golden restore settings");
        assert!(
            golden_restore_settings.volume_mounts.is_empty(),
            "non-prebooted golden restore settings must defer volume mounts to post-restore vm.add-disk + AttachVolumes"
        );
    }

    #[test]
    fn metal_unified_disk_bytes_matches_pod_settings_unified_disk_bytes() {
        for disk_gib in [2_u32, 32, 120] {
            let settings = PodSettings {
                vcpus: 2,
                memory_mib: 8_192,
                state_disk_bytes: u64::from(disk_gib) * 1024 * 1024 * 1024,
                root_disk_bytes: super::super::settings::DEFAULT_ROOT_DISK_BYTES,
                docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
                workspace_image: "example".into(),
                image_source: PodImageSource::OciPull,
                platform_peers: Vec::new(),
                udp_peers: Vec::new(),
                vm_state: VmState::Existing,
                egress_mode: EgressMode::Broker,
                workspace_init: HostedWorkspaceInit::Systemd,
                restore_generation: None,
                runtime_image_digest: None,
                oci_pull_only: false,
                workspace_block_device: None,
                migration_generation: None,
                migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                migration_peer_cert_sha256: None,
            };
            assert_eq!(
                metal_unified_disk_bytes(disk_gib),
                settings.unified_disk_bytes(),
                "disk_gib={disk_gib}"
            );
        }
        assert_eq!(metal_unified_disk_bytes(0), metal_unified_disk_bytes(2));
    }

    #[test]
    fn validate_vm_hotplug_volumes_dir_enforces_strict_engine_root_containment() {
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/w0-abcd1234");
        let shared_volumes = dir.path().join("volumes");
        let private_volumes = engine_root.join("volumes");
        std::fs::create_dir_all(&shared_volumes).unwrap();
        std::fs::create_dir_all(&private_volumes).unwrap();

        // None is always allowed.
        assert_eq!(
            validate_vm_hotplug_volumes_dir(&engine_root, None).unwrap(),
            None
        );
        // Private <engine_root>/volumes is allowed.
        assert_eq!(
            validate_vm_hotplug_volumes_dir(&engine_root, Some(&private_volumes)).unwrap(),
            Some(private_volumes.clone())
        );
        // Shared <state_root>/volumes outside engine_root is refused.
        assert!(validate_vm_hotplug_volumes_dir(&engine_root, Some(&shared_volumes)).is_err());
        // engine_root itself is refused.
        assert!(validate_vm_hotplug_volumes_dir(&engine_root, Some(&engine_root)).is_err());
        // Non-existent subdir is refused.
        assert!(
            validate_vm_hotplug_volumes_dir(&engine_root, Some(&engine_root.join("missing")))
                .is_err()
        );
        // Symlink inside engine_root pointing to shared_volumes is refused.
        let symlink_dir = engine_root.join("volumes-link");
        std::os::unix::fs::symlink(&shared_volumes, &symlink_dir).unwrap();
        assert!(validate_vm_hotplug_volumes_dir(&engine_root, Some(&symlink_dir)).is_err());
    }

    #[test]
    fn inline_target_state_disk_bytes_requires_pre_resized_state_disk_and_clears_before_sleep_attach()
     {
        let base_bytes = 32_u64 * 1024 * 1024 * 1024;
        let expected_120g = metal_unified_disk_bytes(120);

        // When `pre_resize_socket` was None (`pre_resized_state_disk == false`),
        // `target_state_disk_bytes` MUST remain `None` so guest PID 1 does not
        // stall for 2 s polling an unresized block device during Activate.
        assert_eq!(
            compute_inline_target_state_disk_bytes(base_bytes, 120, true, true, false),
            None
        );

        // Only when `vm.resize-disk` actually ran pre-Activate AND disk grew AND
        // guest initramfs supports inline resize AND inline binding is present
        // do we emit `Some(target_bytes)`.
        assert_eq!(
            compute_inline_target_state_disk_bytes(base_bytes, 120, true, true, true),
            Some(expected_120g)
        );
        // Same disk size, missing guest initramfs capability, or absent inline binding -> None.
        assert_eq!(
            compute_inline_target_state_disk_bytes(base_bytes, 32, true, true, true),
            None
        );
        assert_eq!(
            compute_inline_target_state_disk_bytes(base_bytes, 120, false, true, true),
            None
        );
        assert_eq!(
            compute_inline_target_state_disk_bytes(base_bytes, 120, true, false, true),
            None
        );

        // Clearing one-shot Activate fields before `MetalSleepControl::attach`
        // strips `target_state_disk_bytes` while keeping auth tokens intact so
        // hibernate/resume never re-triggers resize polling.
        let mut tokens = HostedTokens {
            binding: "daemon-tok".to_owned(),
            credential: Some("daemon-tok".to_owned()),
            egress: Some("egress-tok".to_owned()),
            inline_binding: None,
            target_state_disk_bytes: Some(expected_120g),
        };
        clear_one_shot_activate_token_fields(&mut tokens);
        assert_eq!(tokens.target_state_disk_bytes, None);
        assert_eq!(tokens.binding, "daemon-tok");
        assert_eq!(tokens.egress.as_deref(), Some("egress-tok"));

        // Rolling-upgrade safety: `state_filesystem_resized` MUST be cleared and
        // omitted on the wire whenever `target_state_disk_bytes` was not
        // requested (e.g. old/rolled-back `cw-metal-worker` with
        // `deny_unknown_fields` on `TokensAck`).
        let mut ack = TokensAck {
            inline_bound: true,
            state_filesystem_resized: true,
            ..TokensAck::default()
        };
        sanitize_tokens_ack_for_request(&mut ack, false);
        assert!(!ack.state_filesystem_resized);
        let ack_json = serde_json::to_string(&ack).expect("serialize sanitized ack");
        assert!(!ack_json.contains("state_filesystem_resized"));

        let mut ack_requested = TokensAck {
            inline_bound: true,
            state_filesystem_resized: true,
            ..TokensAck::default()
        };
        sanitize_tokens_ack_for_request(&mut ack_requested, true);
        assert!(ack_requested.state_filesystem_resized);

        // `MetalHostedVmSpec::pre_resized_state_disk` defaults to false and is
        // omitted on the wire when false so older supervisors with
        // `deny_unknown_fields` deserialize cleanly.
        let mut spec = sample_spec();
        assert!(!spec.pre_resized_state_disk);
        let json_false = serde_json::to_string(&spec).expect("serialize false");
        assert!(!json_false.contains("pre_resized_state_disk"));
        let decoded_false: MetalHostedVmSpec =
            serde_json::from_str(&json_false).expect("deserialize false");
        assert!(!decoded_false.pre_resized_state_disk);

        spec.pre_resized_state_disk = true;
        let json_true = serde_json::to_string(&spec).expect("serialize true");
        assert!(json_true.contains("\"pre_resized_state_disk\":true"));
        let decoded_true: MetalHostedVmSpec =
            serde_json::from_str(&json_true).expect("deserialize true");
        assert!(decoded_true.pre_resized_state_disk);
    }
}
