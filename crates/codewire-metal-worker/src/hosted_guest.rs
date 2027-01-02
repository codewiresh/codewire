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
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use codewire_local_vmm::image_disk::{CUSTOM_IMAGE_DISK_ID_SENTINEL, CustomImageDiskRecord};
use codewire_local_vmm::oci::RegistryReference;
use codewire_local_vmm::pod_runtime::metal_guest::{
    GOLDEN_MANIFEST_FILE, GoldenPullVmManifest, GoldenSnapshotManifest, MetalCustomOciImage,
    MetalHostedConfidentialSpec, MetalHostedGuestConfig, MetalHostedStandbySpec,
    MetalHostedVmEvent, MetalHostedVmSpec, MetalOciPullSpec, MetalRecordSink, MetalWarmOciPullSpec,
    PreAdmittedMetalRuntime, SealedGoldenSnapshotHandle,
    activate_metal_hosted_standby_with_records,
    boot_metal_hosted_from_golden_snapshot_with_records, boot_metal_hosted_standby,
    boot_metal_hosted_standby_from_golden_snapshot, boot_metal_hosted_vm_with_records,
    capture_metal_golden_oci_pull_vm, capture_metal_hosted_golden_snapshot,
    compute_golden_pull_vm_key, compute_golden_snapshot_key_for_image,
    compute_golden_snapshot_key_for_image_with_nested_kvm, metal_hosted_state_disk_exists,
    pre_admit_metal_hosted_runtime_with_pvh_cache, prune_stale_golden_snapshots,
    pull_metal_oci_image, pull_metal_oci_image_from_golden, resolve_metal_oci_mirror_addr,
    seed_empty_state_disk_from_template, stage_custom_oci_image_disk, stage_erofs_layer_disks,
    stage_golden_snapshot_with_sealed_handle, verify_sealed_golden_snapshot_handle,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::Notify;

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::erofs_nvme_cache::{
    DEFAULT_EROFS_SINGLEFLIGHT_WAIT_TIMEOUT, ErofsLayerPinGuard, NvmeErofsLayerCache,
};
use crate::error::WorkerError;
use crate::hosted_guest_golden::{
    ActiveKeyLeaseGuard, ActiveKeyLeases, BoundedLruKeys, CW_METAL_EROFS_CACHE_MAX_BYTES_ENV,
    CW_METAL_EROFS_CACHE_MAX_ENTRIES_ENV, CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES_ENV,
    CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES_ENV, DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES,
    DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES, MAX_EROFS_CACHE_MAX_BYTES,
    MAX_GOLDEN_SNAPSHOT_MAX_ENTRIES, MAX_OCI_IMAGE_CACHE_MAX_ENTRIES, MIN_EROFS_CACHE_MAX_BYTES,
    SealedGoldenHandleCache, dir_disk_bytes_no_follow, parse_auto_golden_snapshot_enabled,
    parse_bounded_cache_bytes, parse_bounded_cache_max, scan_rehydratable_cache_dirs,
};
use crate::hosted_guest_launcher::{
    SupervisorChild, can_use_shared_prebooted_uid, finalize_standby_claim_uid_override,
    select_standby_activate_claim_uid, spawn_unprivileged_supervisor as spawn_supervisor_pair,
    stop_supervisor_child_with_timeout,
};
use crate::hosted_guest_oci_layer_singleflight::{
    MAX_SCHEDULER_HINT_CACHED_OCI_IMAGES, ZotErofsLayerPlan, collect_bounded_cached_oci_images,
    resolve_zot_erofs_layer_plan,
};
use crate::hosted_guest_oci_preseed::{
    OciPreseedConfig, OciPreseedState, head_zot_manifest_digest, remove_sealed_oci_cache_dir,
    run_bounded_parallel, swap_oci_cache_dir,
};
use crate::hosted_guest_oci_pull::{
    CW_METAL_EROFS_LAYERS_ENABLED_ENV, ErofsPromotionPolicy, GoldenPullVmConfig, GoldenPullVmState,
    PullExchangeError, WARM_PULL_VM_RETRY_BACKOFF, admit_image_erofs_layers,
    exchange_pull_supervisor_command, is_legacy_golden_pull_fallback_message,
    parse_erofs_layers_enabled, promote_staged_erofs_layers_into_cache,
    seal_golden_pull_bundle_for_publish, select_erofs_promotion_policy,
    should_fallback_golden_pull_error, stage_golden_pull_bundle_for_vm,
    validate_sealed_per_image_erofs_dir,
};
use crate::hosted_guest_sleep::{
    HostedSupervisorLiveCommand, RuntimeLogStore, SupervisorLiveBridge,
    read_supervisor_reply_capturing_records,
};
use crate::hosted_guest_warm_pool::{
    CW_METAL_WARM_POOL_REFILL_CONCURRENCY_ENV, STATE_DISK_CH_ID, UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
    UNIVERSAL_WARM_POOL_BASE_SHAPE, UNIVERSAL_WARM_POOL_MAX_DISK_GIB,
    UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB, UNIVERSAL_WARM_POOL_MAX_VCPUS, canonical_warm_pool_shape,
    claim_standby_trigger_then_overlap_activate, collapse_universal_warm_pool_targets,
    is_universal_warm_pool_eligible, parse_warm_pool_refill_concurrency, resize_standby_for_claim,
    standby_holder_cgroup_handle, standby_shape_satisfies_request,
    trigger_standby_cgroup_and_resize_for_claim, trigger_standby_resize_for_claim,
    unified_state_disk_bytes,
};
use crate::nvme_evictor::{
    NvmeCacheEvictionTier, NvmeEvictionTier, NvmePressureEvictor, TierEvictionOutcome,
};
use crate::types::LaunchMode;
use crate::uid_pool::DEFAULT_UID_BASE;
use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

/// Selects the [`SignedInlineBinding`] forwarded on `ColdBoot` / `CaptureRestore`.
/// Confidential SEV-SNP VMs require remote attestation and never accept a
/// host-relayed inline binding.
fn select_cold_boot_inline_binding(
    is_confidential: bool,
    effective_inline_binding: Option<
        &codewire_vmm_guest_probe::hosted_control::SignedInlineBinding,
    >,
) -> Option<codewire_vmm_guest_probe::hosted_control::SignedInlineBinding> {
    if is_confidential {
        None
    } else {
        effective_inline_binding.cloned()
    }
}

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
/// (`count:vcpus:memory_mib:disk_gib`, e.g.
/// `4:1:1024:120,2:2:8192:120,2:4:8192:120,1:8:16384:120`).
/// Each standby VM boots full `HostedWorkspaceInit::Systemd` with zero tenant
/// state and waits for tenant tokens on activate.
pub const CW_METAL_WARM_POOL_SHAPES_ENV: &str = "CW_METAL_WARM_POOL_SHAPES";
/// Optional explicit per-node memory ceiling (MiB, `>= 512`) for resident and
/// booting warm-pool standbys (#8109 L10).
pub const CW_METAL_WARM_POOL_MAX_MEMORY_MIB_ENV: &str = "CW_METAL_WARM_POOL_MAX_MEMORY_MIB";
/// Optional percentage (`1..=80`) of node allocatable memory that warm-pool
/// standbys may occupy (#8109 L10). When both MiB and percent caps are set,
/// the stricter limit applies.
pub const CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT_ENV: &str = "CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT";
/// Opt-in flag (`true`/`1`/`yes`) enabling automatic content-addressed
/// post-systemd/post-boot golden snapshots (`vm.snapshot` + `vm.restore` with
/// `memory_restore_mode=copyonwrite`, zero secrets/tokens/keys, machine-id and
/// CRNG reset on activate) to eliminate both kernel+initrd and pre-systemd
/// boot tax with 0 idle RAM.
pub const CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV: &str = "CW_METAL_AUTO_GOLDEN_SNAPSHOT";
/// Maximum number of recently used custom OCI images (plus pre-seeded OCI
/// golden warm targets) that keep 1 pre-booted zero-secret warm standby
/// (LRU-evicted, default `4` or the configured pre-seed target count when
/// higher, max `16`, `0` disables).
pub const CW_METAL_OCI_WARM_STANDBY_MAX_ENV: &str = "CW_METAL_OCI_WARM_STANDBY_MAX";
/// Idle TTL in seconds before an unused OCI warm standby is automatically
/// torn down back to 0 RAM (default `300`, max `3600`).
pub const CW_METAL_OCI_WARM_STANDBY_TTL_SECS_ENV: &str = "CW_METAL_OCI_WARM_STANDBY_TTL_SECS";

/// Maximum total standby VMs allowed per worker node (bounded further by
/// `WarmPoolMemoryCap`, `WorkerMemoryBudget`, and live RSS/PSI guardrails).
const MAX_WARM_POOL_TOTAL: usize = 64;
const DEFAULT_OCI_WARM_STANDBY_MAX: usize = 4;
const MAX_OCI_WARM_STANDBY_MAX: usize = 16;
const DEFAULT_OCI_WARM_STANDBY_TTL_SECS: u64 = 300;
const MAX_OCI_WARM_STANDBY_TTL_SECS: u64 = 3600;
use crate::uid_pool::{WARM_POOL_UID_CAPACITY, WARM_POOL_UID_OFFSET};
/// Disjoint UID offset above `CW_METAL_UID_BASE` reserved for golden snapshot capture.
const GOLDEN_UID_OFFSET: u32 = 20_000;
/// Disjoint UID offset above `CW_METAL_UID_BASE` reserved for Phase 1 OCI image pulls.
const OCI_PULL_UID_OFFSET: u32 = 30_000;
/// Backoff after a failed standby boot before retrying refill.
const WARM_POOL_RETRY_BACKOFF: Duration = Duration::from_secs(5);
/// Periodic liveness sweep interval for idle warm-pool standbys so exited
/// standbys (e.g. after a `cw-metal-vmm-holder` restart) are evicted and
/// refilled before user creates hit them (#8109).
const WARM_POOL_LIVENESS_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Canonical env var configuring the in-cluster pull-through OCI mirror
/// (`IPv4:port`, matching `codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV`).
/// Used strictly by the Phase 1 OCI pull VM and never forwarded into Phase 2
/// `HostedSettings.environment`.
pub const CW_METAL_OCI_MIRROR_ADDR_ENV: &str = "CODEWIRE_OCI_MIRROR_ADDR";
/// Legacy env var name kept as a fallback for existing `cw-metal-worker`
/// manifests until they switch to `CODEWIRE_OCI_MIRROR_ADDR`.
pub const CW_METAL_OCI_MIRROR_ADDR_COMPAT_ENV: &str = "CODEWIRE_POD_RUNTIME_OCI_MIRROR_ADDR";

const HOSTED_PASSTHROUGH_ENV_KEYS: &[&str] = &[
    "CODEWIRE_WORKSPACE_BINDING_URL",
    "CODEWIRE_WORKSPACE_BINDING_ADDR",
    "CODEWIRE_EGRESS_STREAM_ADDR",
    "CODEWIRE_API_ADDR",
    "CODEWIRE_MESH_ADDR",
    "CODEWIRE_DERP_ADDR",
    "CODEWIRE_CLUSTER_DNS_IP",
];

fn collect_hosted_passthrough_env(
    get: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut hosted_env = BTreeMap::new();
    for key in HOSTED_PASSTHROUGH_ENV_KEYS {
        if let Some(val) = get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                hosted_env.insert((*key).to_owned(), trimmed.to_owned());
            }
        }
    }
    hosted_env
}

fn read_oci_mirror_addr(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    for key in [
        CW_METAL_OCI_MIRROR_ADDR_ENV,
        CW_METAL_OCI_MIRROR_ADDR_COMPAT_ENV,
    ] {
        if let Some(val) = get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

const SUPERVISOR_STOP_TIMEOUT: Duration = Duration::from_secs(10);
// Bounded graceful window for supervisor destroy after `vm.shutdown` +
// `Destroy` so Cloud Hypervisor closes KVM fds in userspace before SIGKILL.
const SUPERVISOR_DESTROY_TIMEOUT: Duration = Duration::from_secs(3);
const SUPERVISOR_HIBERNATE_STOP_TIMEOUT: Duration = Duration::from_secs(360);

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum HostedSupervisorCommand {
    ColdBoot {
        config: MetalHostedGuestConfig,
        spec: MetalHostedVmSpec,
    },
    ConfidentialColdBoot {
        config: MetalHostedGuestConfig,
        spec: MetalHostedConfidentialSpec,
    },
    Standby {
        config: MetalHostedGuestConfig,
        standby: MetalHostedStandbySpec,
    },
    StandbyFromGolden {
        config: MetalHostedGuestConfig,
        standby: MetalHostedStandbySpec,
        manifest: Box<GoldenSnapshotManifest>,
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
    PullOciImage {
        config: MetalHostedGuestConfig,
        spec: MetalOciPullSpec,
    },
    CaptureGoldenPullOciImage {
        config: MetalHostedGuestConfig,
        spec: MetalWarmOciPullSpec,
        output_dir: PathBuf,
        key: String,
    },
    PullOciImageFromGolden {
        config: MetalHostedGuestConfig,
        spec: MetalOciPullSpec,
        manifest: Box<GoldenPullVmManifest>,
        staged_golden_dir: PathBuf,
    },
}

/// Current `cw-metal-worker <-> __metal-hosted-supervisor` line-delimited JSON
/// IPC protocol version.
///
/// Protocol v2 removes `#[serde(deny_unknown_fields)]` across all supervisor
/// request/activate/reply structs and omits default optional fields on the wire
/// so newer workers negotiate cleanly with older supervisors and older holders.
pub const SUPERVISOR_IPC_PROTOCOL_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
pub(crate) struct HostedSupervisorActivate {
    pub(crate) spec: MetalHostedVmSpec,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum HostedSupervisorReply {
    Standby {
        pid: u32,
        #[serde(default)]
        prebooted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_socket: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_version: Option<u32>,
    },
    WarmPullReady {
        pid: u32,
    },
    Captured {
        key: String,
    },
    Pulled {
        build_id: String,
        image_reference: String,
    },
    Ready {
        pid: u32,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
        #[serde(default)]
        tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_version: Option<u32>,
    },
    RuntimeRecord {
        line: String,
    },
    HibernateArmed,
    Woke,
    VolumesDetached,
    FilesystemsTrimmed,
    StateFilesystemResized,
    ResourcesUpdated,
    DirectUdpStarted {
        port: u16,
    },
    VmmUpgraded {
        old_pid: u32,
        new_pid: u32,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
        transfer_ms: u64,
        cutover_ms: u64,
        network_reattach_ms: u64,
        total_ms: u64,
        network_worker_respawned: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vmm_sha256: Option<String>,
    },
    /// CH v2 committed and replaced CH v1 as the live VMM process, but a
    /// post-commit step (such as state-file write or network-worker reattach)
    /// failed. Carries the live CH v2 identity so `cw-metal-worker` updates
    /// `ManagedVm` and `ControlManifest` before surfacing the error.
    VmmUpgradePartialCommit {
        new_pid: u32,
        api_socket: PathBuf,
        vsock_socket: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vmm_sha256: Option<String>,
        message: String,
    },
    GoldenPullFallback {
        message: String,
    },
    Error {
        message: String,
    },
}

/// Return freed transient boot/activate heap pages back to the host kernel on
/// Linux glibc so idle per-VM supervisors keep minimal private dirty RSS across
/// hundreds of VMs.
pub(crate) fn trim_supervisor_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: `malloc_trim(0)` is safe to call on Linux glibc outside
        // signal handlers and releases unused heap pages back to the OS.
        let _ = unsafe { libc::malloc_trim(0) };
    }
}

pub(crate) fn write_supervisor_reply(reply: &HostedSupervisorReply) -> anyhow::Result<()> {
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
    codewire_local_vmm::install_inherited_vmm_netns_launcher()
        .context("install inherited VMM netns launcher")?;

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

    let record_sink: MetalRecordSink = Arc::new(|line: &str| {
        let _ = write_supervisor_reply(&HostedSupervisorReply::RuntimeRecord {
            line: line.to_owned(),
        });
    });

    let mut vm = match cmd {
        HostedSupervisorCommand::ConfidentialColdBoot { config, spec } => {
            return crate::hosted_guest_confidential::run_confidential_supervisor(
                config, spec, sigterm, sigint,
            )
            .await;
        }
        HostedSupervisorCommand::ColdBoot { config, spec } => {
            match boot_metal_hosted_vm_with_records(&config, &spec, Arc::clone(&record_sink)).await
            {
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
        HostedSupervisorCommand::PullOciImage { config, spec } => {
            match pull_metal_oci_image(&config, &spec).await {
                Ok(record) => {
                    write_supervisor_reply(&HostedSupervisorReply::Pulled {
                        build_id: record.build_id,
                        image_reference: record.image_reference,
                    })?;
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
        HostedSupervisorCommand::CaptureGoldenPullOciImage {
            config,
            spec,
            output_dir,
            key,
        } => match capture_metal_golden_oci_pull_vm(&config, &spec, &output_dir, key).await {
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
        },
        HostedSupervisorCommand::PullOciImageFromGolden {
            config,
            spec,
            manifest,
            staged_golden_dir,
        } => {
            match pull_metal_oci_image_from_golden(&config, &spec, &manifest, &staged_golden_dir)
                .await
            {
                Ok(record) => {
                    write_supervisor_reply(&HostedSupervisorReply::Pulled {
                        build_id: record.build_id,
                        image_reference: record.image_reference,
                    })?;
                    return Ok(());
                }
                Err(err) => {
                    let reply = if should_fallback_golden_pull_error(&err) {
                        HostedSupervisorReply::GoldenPullFallback {
                            message: err.to_string(),
                        }
                    } else {
                        HostedSupervisorReply::Error {
                            message: err.to_string(),
                        }
                    };
                    let _ = write_supervisor_reply(&reply);
                    return Err(anyhow!(err));
                }
            }
        }
        HostedSupervisorCommand::RestoreGolden {
            config,
            spec,
            manifest,
        } => match boot_metal_hosted_from_golden_snapshot_with_records(
            &config,
            &spec,
            &manifest,
            Arc::clone(&record_sink),
        )
        .await
        {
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
            match finish_supervisor_standby_activation(
                standby_vm,
                &config,
                &mut stdin,
                &mut sigterm,
                &mut sigint,
                Arc::clone(&record_sink),
            )
            .await?
            {
                Some(vm) => vm,
                None => return Ok(()),
            }
        }
        HostedSupervisorCommand::StandbyFromGolden {
            config,
            standby,
            manifest,
        } => {
            let standby_vm =
                match boot_metal_hosted_standby_from_golden_snapshot(&config, &standby, &manifest)
                    .await
                {
                    Ok(vm) => vm,
                    Err(err) => {
                        let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                            message: err.to_string(),
                        });
                        return Err(anyhow!(err));
                    }
                };
            match finish_supervisor_standby_activation(
                standby_vm,
                &config,
                &mut stdin,
                &mut sigterm,
                &mut sigint,
                Arc::clone(&record_sink),
            )
            .await?
            {
                Some(vm) => vm,
                None => return Ok(()),
            }
        }
    };

    write_supervisor_reply(&HostedSupervisorReply::Ready {
        pid: vm.pid(),
        api_socket: vm.api_socket().to_path_buf(),
        vsock_socket: vm.vsock_socket().to_path_buf(),
        tokens_ack: vm.tokens_ack().clone(),
        protocol_version: Some(SUPERVISOR_IPC_PROTOCOL_VERSION),
    })?;
    trim_supervisor_heap();

    let mut armed_notified = false;
    let mut discard_guest_state = false;
    let mut direct_udp_handle: Option<crate::direct_udp::SupervisorDirectUdpHandle> = None;
    let survive_stdin_eof = std::env::var("CW_METAL_SUPERVISOR_SURVIVE_STDIN_EOF")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
    let mut stdin_open = true;
    let mut live_line = String::new();
    // Matches `egress_signal::INTERVAL` (10 s) while VMM/helper exits and
    // hibernate arming are driven immediately by `wait_exit_or_hibernate_arm`.
    let mut state_tick = tokio::time::interval(Duration::from_secs(10));
    state_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            res = stdin.read_line(&mut live_line), if stdin_open => {
                match res {
                    Ok(0) | Err(_) => {
                        if survive_stdin_eof {
                            stdin_open = false;
                        } else {
                            break;
                        }
                    }
                    Ok(_) => {
                        let trimmed = live_line.trim();
                        if !trimmed.is_empty()
                            && let Ok(cmd) = serde_json::from_str::<HostedSupervisorLiveCommand>(trimmed)
                        {
                            match cmd {
                                HostedSupervisorLiveCommand::Wake => match vm.wake().await {
                                    Ok(()) => {
                                        let _ = write_supervisor_reply(&HostedSupervisorReply::Woke);
                                        trim_supervisor_heap();
                                    }
                                    Err(err) => {
                                        let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                                            message: err.to_string(),
                                        });
                                    }
                                },
                                HostedSupervisorLiveCommand::DetachVolumes => {
                                    match vm.detach_volumes().await {
                                        Ok(()) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::VolumesDetached,
                                            );
                                        }
                                        Err(err) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::Error {
                                                    message: err.to_string(),
                                                },
                                            );
                                        }
                                    }
                                }
                                HostedSupervisorLiveCommand::TrimFilesystems { budget_ms } => {
                                    match vm
                                        .trim_filesystems(Duration::from_millis(budget_ms))
                                        .await
                                    {
                                        Ok(()) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::FilesystemsTrimmed,
                                            );
                                            trim_supervisor_heap();
                                        }
                                        Err(err) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::Error {
                                                    message: err.to_string(),
                                                },
                                            );
                                        }
                                    }
                                }
                                HostedSupervisorLiveCommand::ResizeStateFilesystem {
                                    target_bytes,
                                } => match vm.resize_state_filesystem(target_bytes).await {
                                    Ok(()) => {
                                        let _ = write_supervisor_reply(
                                            &HostedSupervisorReply::StateFilesystemResized,
                                        );
                                        trim_supervisor_heap();
                                    }
                                    Err(err) => {
                                        let _ = write_supervisor_reply(
                                            &HostedSupervisorReply::Error {
                                                message: err.to_string(),
                                            },
                                        );
                                    }
                                },
                                HostedSupervisorLiveCommand::UpdateResources {
                                    vcpus,
                                    memory_mib,
                                } => {
                                    vm.update_live_resources(vcpus, memory_mib);
                                    let _ = write_supervisor_reply(
                                        &HostedSupervisorReply::ResourcesUpdated,
                                    );
                                }
                                HostedSupervisorLiveCommand::StartDirectUdp { spec } => {
                                    let port = spec.bind_addr.port();
                                    match crate::direct_udp::spawn_supervisor_direct_udp_tailnet(
                                        *spec,
                                        vm.vsock_socket().to_path_buf(),
                                    ) {
                                        Ok(handle) => {
                                            if let Some(prev) = direct_udp_handle.replace(handle) {
                                                prev.shutdown();
                                            }
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::DirectUdpStarted { port },
                                            );
                                        }
                                        Err(err) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::Error {
                                                    message: format!(
                                                        "start supervisor direct-UDP tailnet: {err:#}"
                                                    ),
                                                },
                                            );
                                        }
                                    }
                                }
                                HostedSupervisorLiveCommand::Destroy => {
                                    discard_guest_state = true;
                                    break;
                                }
                                HostedSupervisorLiveCommand::UpgradeVmm {
                                    target_vmm_binary,
                                    target_vmm_sha256,
                                    timeout_ms,
                                } => {
                                    let Some(expected_sha256) = target_vmm_sha256
                                        .filter(|s| !s.is_empty())
                                    else {
                                        let _ = write_supervisor_reply(
                                            &HostedSupervisorReply::Error {
                                                message:
                                                    "target_vmm_sha256 is required for in-place VMM upgrade"
                                                        .to_owned(),
                                            },
                                        );
                                        live_line.clear();
                                        continue;
                                    };
                                    let transfer_timeout = Duration::from_millis(timeout_ms.clamp(
                                        crate::types::MIN_VMM_UPGRADE_TIMEOUT_MS,
                                        crate::types::MAX_VMM_UPGRADE_TIMEOUT_MS,
                                    ));
                                    let pre_pid = vm.pid();
                                    let options = codewire_local_vmm::runner::VmmUpgradeOptions {
                                        new_vmm_binary: target_vmm_binary,
                                        new_vmm_sha256: expected_sha256.clone(),
                                        allowed_roots: vm.allowed_vmm_upgrade_roots(),
                                        transfer_timeout,
                                        network_reattach_timeout:
                                            crate::hosted_guest_sleep::VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT,
                                    };
                                    match vm.upgrade_vmm_in_place(options).await {
                                        Ok(report) => {
                                            let _ = write_supervisor_reply(
                                                &HostedSupervisorReply::VmmUpgraded {
                                                    old_pid: report.old_pid,
                                                    new_pid: report.new_pid,
                                                    api_socket: report.api_socket,
                                                    vsock_socket: report.vsock_socket,
                                                    transfer_ms: report.transfer_ms,
                                                    cutover_ms: report.cutover_ms,
                                                    network_reattach_ms: report.network_reattach_ms,
                                                    total_ms: report.total_ms,
                                                    network_worker_respawned: report
                                                        .network_worker_respawned,
                                                    vmm_sha256: report.new_vmm_sha256,
                                                },
                                            );
                                            trim_supervisor_heap();
                                        }
                                        Err(err) => {
                                            if vm.pid() != pre_pid {
                                                let _ = write_supervisor_reply(
                                                    &HostedSupervisorReply::VmmUpgradePartialCommit {
                                                        new_pid: vm.pid(),
                                                        api_socket: vm.api_socket().to_path_buf(),
                                                        vsock_socket: vm
                                                            .vsock_socket()
                                                            .to_path_buf(),
                                                        vmm_sha256: Some(expected_sha256),
                                                        message: err.to_string(),
                                                    },
                                                );
                                            } else {
                                                let _ = write_supervisor_reply(
                                                    &HostedSupervisorReply::Error {
                                                        message: err.to_string(),
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        live_line.clear();
                    }
                }
            }
            event = vm.wait_exit_or_hibernate_arm(!armed_notified) => match event {
                Ok(MetalHostedVmEvent::HibernateArmed) => {
                    armed_notified = true;
                    let _ = write_supervisor_reply(&HostedSupervisorReply::HibernateArmed);
                }
                Ok(MetalHostedVmEvent::Exited(_)) | Err(_) => break,
            },
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = state_tick.tick() => {
                vm.write_state_when_due().await;
            }
        }
    }

    if let Some(handle) = direct_udp_handle.take() {
        handle.shutdown();
    }
    if discard_guest_state {
        let _ = vm.stop_discarding_guest_state().await;
    } else {
        let _ = vm.stop().await;
    }
    Ok(())
}

async fn finish_supervisor_standby_activation(
    standby_vm: codewire_local_vmm::pod_runtime::metal_guest::MetalHostedStandbyVm,
    config: &MetalHostedGuestConfig,
    stdin: &mut BufReader<tokio::io::Stdin>,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    record_sink: MetalRecordSink,
) -> anyhow::Result<Option<codewire_local_vmm::pod_runtime::metal_guest::MetalHostedVm>> {
    write_supervisor_reply(&HostedSupervisorReply::Standby {
        pid: standby_vm.pid(),
        prebooted: standby_vm.is_prebooted(),
        api_socket: Some(standby_vm.api_socket().to_path_buf()),
        protocol_version: Some(SUPERVISOR_IPC_PROTOCOL_VERSION),
    })?;
    trim_supervisor_heap();

    let mut activate_line = String::new();
    let read_res = tokio::select! {
        res = stdin.read_line(&mut activate_line) => Some(res),
        _ = sigterm.recv() => None,
        _ = sigint.recv() => None,
    };
    let Some(Ok(_bytes)) = read_res.filter(|r| matches!(r, Ok(n) if *n > 0)) else {
        let _ = standby_vm.stop().await;
        return Ok(None);
    };
    let activate: HostedSupervisorActivate = match serde_json::from_str(activate_line.trim()) {
        Ok(activate) => activate,
        Err(err) => {
            let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                message: format!("decode hosted supervisor activate: {err}"),
            });
            let _ = standby_vm.stop().await;
            return Err(anyhow!(err));
        }
    };
    match activate_metal_hosted_standby_with_records(
        standby_vm,
        config,
        &activate.spec,
        record_sink,
    )
    .await
    {
        Ok(vm) => Ok(Some(vm)),
        Err(err) => {
            let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                message: err.to_string(),
            });
            Err(anyhow!(err))
        }
    }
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

/// Resolve the effective OCI warm-standby LRU capacity. When
/// [`CW_METAL_OCI_WARM_STANDBY_MAX_ENV`] is unset (or unparseable), defaults to
/// at least [`DEFAULT_OCI_WARM_STANDBY_MAX`] and expands to cover all
/// configured pre-seed golden targets (bounded by [`MAX_OCI_WARM_STANDBY_MAX`])
/// so configured pre-seed targets do not skip with `warm_targets_skipped_lru_full`.
/// Explicit numeric overrides (including `0` to disable) are always honored.
fn resolve_oci_warm_standby_max(raw_env: Option<&str>, required_preseed_targets: usize) -> usize {
    let default_cap = DEFAULT_OCI_WARM_STANDBY_MAX.max(required_preseed_targets);
    raw_env
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_cap)
        .min(MAX_OCI_WARM_STANDBY_MAX)
}

/// Parse `CW_METAL_WARM_POOL_SHAPES` (`count:vcpus:memory_mib:disk_gib,...`).
pub fn parse_warm_pool_shapes(raw: &str) -> anyhow::Result<Vec<WarmPoolTarget>> {
    let mut targets = Vec::new();
    let mut seen_shapes = HashSet::new();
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
            count > 0 && (1..=64).contains(&vcpus) && memory_mib >= 512 && disk_gib >= 2,
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: out-of-range values in {entry:?}"
        );
        let shape = WarmPoolShape {
            vcpus,
            memory_mib,
            disk_gib,
        };
        anyhow::ensure!(
            seen_shapes.insert(shape),
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: duplicate shape {vcpus}c/{memory_mib}MiB/{disk_gib}GiB in {entry:?}"
        );
        total = total.saturating_add(count);
        anyhow::ensure!(
            total <= MAX_WARM_POOL_TOTAL,
            "{CW_METAL_WARM_POOL_SHAPES_ENV}: total standby count {total} exceeds max {MAX_WARM_POOL_TOTAL}"
        );
        targets.push(WarmPoolTarget { count, shape });
    }
    Ok(targets)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WarmPoolKey {
    shape: WarmPoolShape,
    /// `None` for the default workspace image; `Some(build_id)` for a sealed
    /// cached custom OCI image.
    oci_build_id: Option<String>,
    /// `true` when booted with `nested=on` and `codewire.nested_kvm=1`.
    /// Kept strictly disjoint from `nested_kvm = false` standbys.
    nested_kvm: bool,
}

impl WarmPoolKey {
    fn default_image(shape: WarmPoolShape) -> Self {
        Self {
            shape,
            oci_build_id: None,
            nested_kvm: false,
        }
    }

    #[cfg(test)]
    fn oci(shape: WarmPoolShape, build_id: impl Into<String>) -> Self {
        Self {
            shape,
            oci_build_id: Some(build_id.into()),
            nested_kvm: false,
        }
    }

    fn for_launch(shape: WarmPoolShape, oci_build_id: Option<String>, nested_kvm: bool) -> Self {
        Self {
            shape,
            oci_build_id,
            nested_kvm,
        }
    }
}

#[derive(Debug, Clone)]
struct OciWarmTarget {
    shape: WarmPoolShape,
    image: Option<CachedOciImage>,
    nested_kvm: bool,
    last_used: Instant,
}

impl OciWarmTarget {
    fn key(&self) -> WarmPoolKey {
        WarmPoolKey::for_launch(
            self.shape,
            self.image.as_ref().map(|img| img.build_id.clone()),
            self.nested_kvm,
        )
    }

    fn matches(&self, shape: WarmPoolShape, build_id: Option<&str>, nested_kvm: bool) -> bool {
        self.shape == shape
            && self.image.as_ref().map(|img| img.build_id.as_str()) == build_id
            && self.nested_kvm == nested_kvm
    }
}

struct StandbySupervisor {
    child: SupervisorChild,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    engine_root: PathBuf,
    uid_slot: crate::uid_pool::UidSlot,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    claim_uid: Option<String>,
    /// True when `claim_uid` came from a post-systemd golden snapshot manifest
    /// and is therefore shared across every standby restored from that golden
    /// snapshot. Shared prebooted UIDs may only be claimed with an inline
    /// binding that rotates the guest daemon to the tenant's unique `claim_uid`.
    claim_uid_shared: bool,
    custom_image: Option<MetalCustomOciImage>,
    api_socket: Option<PathBuf>,
    base_shape: WarmPoolShape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InFlightWarmStandby {
    key: WarmPoolKey,
    shape: WarmPoolShape,
    image_ref: Option<String>,
    nested_kvm: bool,
}

pub(crate) struct WarmPoolState {
    targets: Vec<WarmPoolTarget>,
    universal_enabled: bool,
    memory_cap: crate::memory_budget::WarmPoolMemoryCap,
    cow_working_set_mib: u32,
    /// Lock ordering invariant: whenever both `oci_targets` and `ready` are
    /// acquired together, ALWAYS lock `oci_targets` before `ready`.
    ready: Mutex<HashMap<WarmPoolKey, VecDeque<StandbySupervisor>>>,
    /// Memory (MiB, including per-VM overhead) of standby VMs currently booting
    /// inside `spawn_standby_supervisor`, released under `ready` lock once
    /// pushed into `ready` (or on boot failure).
    in_flight_memory_mib: std::sync::atomic::AtomicU32,
    /// Standby VMs currently booting in parallel inside
    /// `spawn_standby_supervisor`, keyed by unique flight sequence ID.
    /// Lock ordering invariant: whenever both `ready` and `in_flight_standbys`
    /// are acquired together, ALWAYS lock `ready` before `in_flight_standbys`.
    in_flight_standbys: Mutex<HashMap<u64, InFlightWarmStandby>>,
    /// Bounded concurrency semaphore controlling parallel warm-pool standby refills.
    refill_semaphore: Arc<tokio::sync::Semaphore>,
    /// Notified whenever an in-flight standby boot finishes (either promoted
    /// to `ready` or dropped on failure) so a racing matching `create_vm` that
    /// hit `CapacityExhausted` can retry admission instead of failing with 503.
    in_flight_done: Notify,
    oci_lru_max: usize,
    oci_lru_ttl: Duration,
    oci_targets: Mutex<VecDeque<OciWarmTarget>>,
    paused: std::sync::atomic::AtomicBool,
    refill_notify: Notify,
    uid_pool: Arc<crate::uid_pool::UidPool>,
    next_seq: AtomicU64,
}

impl WarmPoolState {
    #[cfg(test)]
    pub(crate) fn new_for_test(uid_base: u32) -> Self {
        Self::new_for_test_with_capacity(uid_base, 16)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_capacity(uid_base: u32, capacity: u32) -> Self {
        Self {
            targets: Vec::new(),
            universal_enabled: true,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: None,
                max_memory_percent: Some(100),
            },
            cow_working_set_mib: 128,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            in_flight_done: Notify::new(),
            oci_lru_max: 0,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(uid_base, capacity).expect("test warm pool uid_pool"),
            ),
            next_seq: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn uid_pool(&self) -> &crate::uid_pool::UidPool {
        &self.uid_pool
    }

    pub(crate) fn allocate_standby_engine_root_name(&self) -> String {
        // 13-char random directory name (`w<12-hex>`) keeps
        // `<state_root>/r/<dir>/vms/<uuid>/vsock.sock` well below Linux's
        // 108-byte `sun_path` limit while preventing deterministic `w0`/`w1`
        // collisions with adopted VMs across `cw-metal-worker` restarts.
        let token = uuid::Uuid::new_v4().simple().to_string();
        format!("w{}", &token[..12])
    }

    async fn wait_for_in_flight_standby(
        &self,
        vcpus: u32,
        memory_mib: u32,
        disk_gib: u32,
        image_ref: Option<&str>,
        nested_kvm: bool,
        timeout: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut tracked_ids: Option<HashSet<u64>> = None;
        loop {
            let notified = self.in_flight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
                let already_ready = ready.iter().any(|(key, queue)| {
                    standby_shape_satisfies_request(
                        key.shape,
                        self.universal_enabled,
                        vcpus,
                        memory_mib,
                        disk_gib,
                    ) && key.nested_kvm == nested_kvm
                        && queue.front().is_some_and(|standby| {
                            standby
                                .custom_image
                                .as_ref()
                                .map(|img| img.image_ref.as_str())
                                == image_ref
                        })
                });
                if already_ready {
                    return true;
                }
                let in_flight = self
                    .in_flight_standbys
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let current_matching: HashSet<u64> = in_flight
                    .iter()
                    .filter(|(_, slot)| {
                        standby_shape_satisfies_request(
                            slot.shape,
                            self.universal_enabled,
                            vcpus,
                            memory_mib,
                            disk_gib,
                        ) && slot.image_ref.as_deref() == image_ref
                            && slot.nested_kvm == nested_kvm
                    })
                    .map(|(id, _)| *id)
                    .collect();
                if let Some(prev) = &tracked_ids
                    && prev.iter().any(|id| !current_matching.contains(id))
                {
                    return true;
                }
                if current_matching.is_empty() {
                    return false;
                }
                tracked_ids = Some(current_matching);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return false;
            }
        }
    }
}

struct InFlightStandbyMemGuard {
    pool: Arc<WarmPoolState>,
    flight_id: u64,
    footprint_mib: u32,
    active: bool,
}

impl InFlightStandbyMemGuard {
    fn acquire(
        pool: Arc<WarmPoolState>,
        footprint_mib: u32,
        key: WarmPoolKey,
        shape: WarmPoolShape,
        image_ref: Option<String>,
        nested_kvm: bool,
    ) -> Self {
        let flight_id = pool.next_seq.fetch_add(1, Ordering::Relaxed);
        pool.in_flight_memory_mib
            .fetch_add(footprint_mib, Ordering::AcqRel);
        pool.in_flight_standbys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                flight_id,
                InFlightWarmStandby {
                    key,
                    shape,
                    image_ref,
                    nested_kvm,
                },
            );
        Self {
            pool,
            flight_id,
            footprint_mib,
            active: true,
        }
    }

    fn release_inner(&mut self) {
        if self.active {
            self.active = false;
            let _ = self.pool.in_flight_memory_mib.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |cur| Some(cur.saturating_sub(self.footprint_mib)),
            );
            self.pool
                .in_flight_standbys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.flight_id);
            self.pool.in_flight_done.notify_waiters();
        }
    }

    fn release_now(mut self) {
        self.release_inner();
    }
}

impl Drop for InFlightStandbyMemGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CachedOciImage {
    cache_dir: PathBuf,
    image_ref: String,
    build_id: String,
    erofs_layer_disks: Vec<PathBuf>,
}

struct InFlightOciPullGuard<'a> {
    in_flight: &'a Mutex<HashMap<String, Arc<Notify>>>,
    key: String,
}

impl Drop for InFlightOciPullGuard<'_> {
    fn drop(&mut self) {
        let notify = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        if let Some(notify) = notify {
            notify.notify_waiters();
        }
    }
}

struct OciPullCleanupGuard {
    engine_root: Option<PathBuf>,
    tmp_dir: Option<PathBuf>,
    helper_cgroup: Option<crate::fs_guard::EphemeralHelperCgroup>,
}

impl Drop for OciPullCleanupGuard {
    fn drop(&mut self) {
        if let Some(cg) = self.helper_cgroup.take() {
            cg.kill_and_drain(Duration::from_secs(2));
        }
        if let Some(engine_root) = self.engine_root.take() {
            let _ = fs::remove_dir_all(&engine_root);
        }
        if let Some(tmp_dir) = self.tmp_dir.take() {
            let _ = fs::remove_dir_all(&tmp_dir);
        }
    }
}

struct OciImageCacheState {
    cache_root: PathBuf,
    staging_root: PathBuf,
    uid_base: u32,
    in_flight: Mutex<HashMap<String, Arc<Notify>>>,
    erofs_cache: Arc<NvmeErofsLayerCache>,
    peer_erofs_fetcher: Mutex<crate::erofs_peer::PeerErofsFetcher>,
    zot_http_client: reqwest::Client,
    active_leases: ActiveKeyLeases,
    lru: Mutex<BoundedLruKeys>,
    ready_refs: Mutex<HashMap<String, String>>,
    next_seq: AtomicU64,
}

struct CachedOciImageLeaseGuard<'a> {
    _image_lease: ActiveKeyLeaseGuard<'a>,
    _erofs_pin: ErofsLayerPinGuard,
}

impl OciImageCacheState {
    #[cfg(test)]
    fn new(cache_root: PathBuf, staging_root: PathBuf, uid_base: u32, max_entries: usize) -> Self {
        Self::new_with_erofs_limits(
            cache_root,
            staging_root,
            uid_base,
            max_entries,
            codewire_local_vmm::erofs_cache::DEFAULT_MAX_EROFS_CACHE_ENTRIES,
            codewire_local_vmm::erofs_cache::DEFAULT_MAX_EROFS_CACHE_BYTES,
        )
    }

    fn new_with_erofs_limits(
        cache_root: PathBuf,
        staging_root: PathBuf,
        uid_base: u32,
        max_entries: usize,
        erofs_max_entries: usize,
        erofs_max_bytes: u64,
    ) -> Self {
        let erofs_dir = cache_root
            .parent()
            .unwrap_or(&cache_root)
            .join("erofs-layer-cache");
        let state = Self {
            cache_root,
            staging_root,
            uid_base,
            in_flight: Mutex::new(HashMap::new()),
            erofs_cache: Arc::new(
                NvmeErofsLayerCache::new(erofs_dir, erofs_max_entries.max(1), erofs_max_bytes)
                    .with_strict_sidecar(true),
            ),
            peer_erofs_fetcher: Mutex::new(crate::erofs_peer::PeerErofsFetcher::default()),
            zot_http_client: reqwest::Client::new(),
            active_leases: ActiveKeyLeases::default(),
            lru: Mutex::new(BoundedLruKeys::new(max_entries)),
            ready_refs: Mutex::new(HashMap::new()),
            next_seq: AtomicU64::new(0),
        };
        let rehydrated = state.rehydrate_from_disk();
        let referenced = state.collect_referenced_erofs_layers();
        let erofs_rehydrated = state.erofs_cache.rehydrate_from_disk(&referenced);
        if rehydrated > 0 || erofs_rehydrated.rehydrated_entries > 0 {
            tracing::info!(
                cache_root = %state.cache_root.display(),
                rehydrated_entries = rehydrated,
                erofs_rehydrated_entries = erofs_rehydrated.rehydrated_entries,
                erofs_rehydrated_bytes = erofs_rehydrated.rehydrated_bytes,
                erofs_quarantined = erofs_rehydrated.quarantined_corrupt,
                "rehydrated OCI image and NVMe EROFS layer caches from disk"
            );
        }
        state
    }

    fn rehydrate_from_disk(&self) -> usize {
        let mut discovered_refs = HashMap::new();
        let keys = scan_rehydratable_cache_dirs(&self.cache_root, |key, dir| {
            let valid_key = key.len() == 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !valid_key {
                return false;
            }
            match codewire_local_vmm::image_disk::admit_custom(dir, None) {
                Ok(admitted) => {
                    discovered_refs.insert(key.to_owned(), admitted.record.image_reference);
                    true
                }
                Err(_) => false,
            }
        });
        let evicted = {
            let mut lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            lru.rehydrate_oldest_first(keys);
            lru.evict_excess(&HashSet::new())
        };
        for evicted_key in &evicted {
            discovered_refs.remove(evicted_key);
            remove_sealed_oci_cache_dir(&self.dir_for_key(evicted_key));
        }
        {
            let mut refs = self
                .ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            refs.extend(discovered_refs);
            for evicted_key in &evicted {
                refs.remove(evicted_key);
            }
        }
        self.lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn record_ready_ref(&self, key: &str, image_ref: String) {
        self.ready_refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), image_ref);
    }

    fn ready_image_refs_mru(&self) -> Vec<String> {
        let keys: Vec<String> = {
            let lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            lru.iter_mru_first().map(str::to_owned).collect()
        };
        let refs = self
            .ready_refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.into_iter()
            .filter_map(|key| refs.get(&key).cloned())
            .collect()
    }

    fn acquire_lease_for_cached(
        &self,
        cached: &CachedOciImage,
    ) -> Option<CachedOciImageLeaseGuard<'_>> {
        let key = cached.cache_dir.file_name()?.to_str()?;
        let erofs_digests: Vec<String> = cached
            .erofs_layer_disks
            .iter()
            .filter_map(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".erofs"))
                    .map(str::to_owned)
            })
            .collect();
        let erofs_pin = self.erofs_cache.pin_layers(&erofs_digests);
        let image_lease = self.active_leases.acquire(key);
        Some(CachedOciImageLeaseGuard {
            _image_lease: image_lease,
            _erofs_pin: erofs_pin,
        })
    }

    fn protected_keys(&self) -> HashSet<String> {
        let mut protected: HashSet<String> = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        self.active_leases.extend_protected(&mut protected);
        protected
    }

    fn has_in_flight_pull(&self) -> bool {
        !self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    fn evict_erofs_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome {
        // Never unlink shared `.erofs` blobs while an OCI pull VM is running
        // against the advertised cached-layer hint list or uploading new layers.
        if self.has_in_flight_pull() {
            return TierEvictionOutcome::default();
        }
        let referenced = self.collect_referenced_erofs_layers();
        let stats = self
            .erofs_cache
            .evict_bytes(&referenced, target_reclaim_bytes);
        TierEvictionOutcome {
            evicted_entries: stats.evicted_entries,
            reclaimed_bytes: stats.evicted_bytes,
        }
    }

    fn evict_oci_images_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome {
        let mut evicted_entries = 0usize;
        let mut reclaimed_bytes = 0u64;
        while reclaimed_bytes < target_reclaim_bytes {
            let victim = {
                let protected = self.protected_keys();
                self.lru
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .evict_one_lru(&protected)
            };
            let Some(key) = victim else {
                break;
            };
            self.ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
            let dir = self.dir_for_key(&key);
            let bytes = dir_disk_bytes_no_follow(&dir);
            remove_sealed_oci_cache_dir(&dir);
            evicted_entries = evicted_entries.saturating_add(1);
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        }
        if evicted_entries > 0 && !self.has_in_flight_pull() {
            let referenced = self.collect_referenced_erofs_layers();
            let remaining = target_reclaim_bytes.saturating_sub(reclaimed_bytes);
            if remaining > 0 {
                let erofs_stats = self.erofs_cache.evict_bytes(&referenced, remaining);
                reclaimed_bytes = reclaimed_bytes.saturating_add(erofs_stats.evicted_bytes);
            }
        }
        TierEvictionOutcome {
            evicted_entries,
            reclaimed_bytes,
        }
    }

    fn key_for(normalized_ref: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"codewire-metal-oci-image-v1\0");
        hasher.update(normalized_ref.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn set_peer_erofs_fetcher(&self, fetcher: crate::erofs_peer::PeerErofsFetcher) {
        *self
            .peer_erofs_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fetcher;
    }

    fn peer_erofs_fetcher(&self) -> crate::erofs_peer::PeerErofsFetcher {
        self.peer_erofs_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn erofs_layer_cache_dir(&self) -> PathBuf {
        self.cache_root
            .parent()
            .unwrap_or(&self.cache_root)
            .join("erofs-layer-cache")
    }

    fn dir_for_key(&self, key: &str) -> PathBuf {
        self.cache_root.join(key)
    }

    async fn load_ready_async(
        self: &Arc<Self>,
        key: &str,
        normalized_ref: &str,
    ) -> Option<CachedOciImage> {
        let cache = Arc::clone(self);
        let key = key.to_owned();
        let normalized_ref = normalized_ref.to_owned();
        tokio::task::spawn_blocking(move || cache.load_ready(&key, &normalized_ref))
            .await
            .ok()
            .flatten()
    }

    fn load_ready(&self, key: &str, normalized_ref: &str) -> Option<CachedOciImage> {
        let dir = self.dir_for_key(key);
        let admitted = codewire_local_vmm::image_disk::admit_custom(&dir, None).ok()?;
        let record = admitted.record;
        let parsed_rec = RegistryReference::parse_normalized(&record.image_reference).ok()?;
        let parsed_req = RegistryReference::parse_normalized(normalized_ref).ok()?;
        if parsed_rec != parsed_req {
            return None;
        }
        let erofs_layer_disks =
            admit_image_erofs_layers(&dir, &self.erofs_cache, &record.erofs_layers).ok()?;
        self.lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .touch(key);
        self.record_ready_ref(key, record.image_reference.clone());
        Some(CachedOciImage {
            cache_dir: dir,
            image_ref: record.image_reference,
            build_id: record.build_id,
            erofs_layer_disks,
        })
    }

    fn pin(&self, key: &str) {
        self.lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pin(key.to_owned());
    }

    fn collect_referenced_erofs_layers(&self) -> std::collections::BTreeSet<String> {
        let mut referenced = std::collections::BTreeSet::new();
        let Ok(entries) = fs::read_dir(&self.cache_root) else {
            return referenced;
        };
        for entry in entries.flatten() {
            let record_path = entry.path().join("record.json");
            let Ok(raw) = fs::read(&record_path) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<CustomImageDiskRecord>(&raw) else {
                continue;
            };
            for layer_key in record.erofs_layers {
                referenced.insert(layer_key);
            }
        }
        referenced
    }

    fn record_and_evict(&self, key: &str) -> Vec<String> {
        let protected = self.protected_keys();
        let evicted = {
            let mut lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            lru.touch(key);
            lru.evict_excess(&protected)
        };
        if !evicted.is_empty() {
            let mut refs = self
                .ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for evicted_key in &evicted {
                refs.remove(evicted_key);
            }
        }
        for evicted_key in &evicted {
            remove_sealed_oci_cache_dir(&self.dir_for_key(evicted_key));
        }
        let referenced_layers = self.collect_referenced_erofs_layers();
        let stats = self.erofs_cache.evict_to_bounds(&referenced_layers);
        if stats.evicted_entries > 0 {
            tracing::info!(
                evicted_entries = stats.evicted_entries,
                evicted_bytes = stats.evicted_bytes,
                retained_entries = stats.retained_entries,
                retained_bytes = stats.retained_bytes,
                "evicted unreferenced EROFS layer blobs from shared cache"
            );
        }
        evicted
    }
}

/// Verify and seal a freshly pulled OCI image staging directory before
/// publishing it into the shared node-local cache:
/// - rejects symlinks on the directory itself, `image.raw`, and `record.json`
/// - rejects hardlink aliasing (`nlink != 1`) and unexpected extra entries
/// - transfers ownership to `target_owner` (`Some((0, 0))` in production) and
///   seals permissions (`0444` files, `0500` directory) BEFORE reading and
///   validating `record.json` so the pull UID can never TOCTOU-swap or poison
///   cached images for subsequent tenants, while per-VM hardlinks can share the
///   sealed RO `image.raw` inode directly without cloning/fsync (#8109).
#[cfg(test)]
fn seal_oci_cache_dir_for_publish(
    tmp_dir: &Path,
    expected_ref: &str,
    target_owner: Option<(u32, u32)>,
) -> Result<CustomImageDiskRecord, WorkerError> {
    seal_oci_cache_dir_for_publish_inner(
        tmp_dir,
        expected_ref,
        target_owner,
        &ErofsPromotionPolicy::DenyUntrusted,
    )
}

fn seal_oci_cache_dir_for_publish_inner(
    tmp_dir: &Path,
    expected_ref: &str,
    target_owner: Option<(u32, u32)>,
    erofs_policy: &ErofsPromotionPolicy,
) -> Result<CustomImageDiskRecord, WorkerError> {
    use std::os::fd::AsRawFd as _;

    let allow_per_image_erofs_dir =
        matches!(erofs_policy, ErofsPromotionPolicy::IsolatePerImage(_));
    let allowlist: &[&str] = if allow_per_image_erofs_dir {
        &[
            "image.raw",
            "record.json",
            codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR,
        ]
    } else {
        &["image.raw", "record.json"]
    };
    let (dir_fd, seen) = crate::fs_guard::seal_dir_tree_fd(
        tmp_dir,
        target_owner,
        0o500,
        0o444,
        allow_per_image_erofs_dir,
        Some(allowlist),
    )?;
    if !seen.contains("image.raw") || !seen.contains("record.json") {
        return Err(WorkerError::Vmm(
            "OCI pull staging dir missing required image.raw or record.json".into(),
        ));
    }

    // Validate record.json strictly AFTER sealing ownership/permissions,
    // reading directly from the pinned sealed directory fd.
    let raw = crate::fs_guard::read_file_at_no_follow(dir_fd.as_raw_fd(), "record.json")?;
    let record: CustomImageDiskRecord = serde_json::from_slice(&raw)
        .map_err(|err| WorkerError::Vmm(format!("decode sealed record.json: {err}")))?;
    record
        .validate()
        .map_err(|err| WorkerError::Vmm(format!("invalid sealed record.json: {err}")))?;
    let parsed_rec =
        RegistryReference::parse_normalized(&record.image_reference).map_err(|err| {
            WorkerError::Vmm(format!(
                "invalid image_reference in sealed record.json: {err}"
            ))
        })?;
    let parsed_expected = RegistryReference::parse_normalized(expected_ref).map_err(|err| {
        WorkerError::InvalidRequest(format!("invalid expected OCI ref {expected_ref:?}: {err}"))
    })?;
    if parsed_rec != parsed_expected {
        return Err(WorkerError::Vmm(format!(
            "sealed record.json image_reference {} does not match requested {}",
            record.image_reference, expected_ref
        )));
    }
    match erofs_policy {
        ErofsPromotionPolicy::DenyUntrusted => {
            if !record.erofs_layers.is_empty() {
                return Err(WorkerError::Vmm(format!(
                    "sealed record.json declared {} EROFS layer(s) under DenyUntrusted policy",
                    record.erofs_layers.len()
                )));
            }
        }
        ErofsPromotionPolicy::AllowPlanned(allowed)
        | ErofsPromotionPolicy::IsolatePerImage(allowed) => {
            for layer_key in &record.erofs_layers {
                if !allowed.contains(layer_key) {
                    return Err(WorkerError::Vmm(format!(
                        "sealed record.json referenced unplanned EROFS layer {layer_key}"
                    )));
                }
            }
        }
    }
    if allow_per_image_erofs_dir {
        validate_sealed_per_image_erofs_dir(tmp_dir, &record.erofs_layers)?;
    }
    Ok(record)
}

/// Blocking post-pull publication pipeline executed on Tokio's blocking pool
/// while the caller holds singleflight and EROFS pin guards: promotes/isolates
/// `.erofs` blobs, seals and validates `record.json`, atomically swaps the
/// image directory into place, verifies layer admission, and updates LRU.
fn publish_pulled_oci_image_blocking(
    oci_cache: &OciImageCacheState,
    target_dir: &Path,
    key: &str,
    normalized_ref: &str,
    seq: u64,
    replace_existing: bool,
    erofs_promotion_policy: &ErofsPromotionPolicy,
) -> Result<CachedOciImage, WorkerError> {
    let promoted_erofs_layers = promote_staged_erofs_layers_into_cache(
        target_dir,
        &oci_cache.erofs_cache,
        Some((0, 0)),
        erofs_promotion_policy,
    )?;
    let sealed_record = seal_oci_cache_dir_for_publish_inner(
        target_dir,
        normalized_ref,
        Some((0, 0)),
        erofs_promotion_policy,
    )?;
    let _ = admit_image_erofs_layers(
        target_dir,
        &oci_cache.erofs_cache,
        &sealed_record.erofs_layers,
    )
    .map_err(|err| {
        WorkerError::Vmm(format!(
            "admit EROFS layer disks for {}: {err}",
            sealed_record.image_reference
        ))
    })?;
    let final_dir = oci_cache.dir_for_key(key);
    if final_dir.exists()
        && !replace_existing
        && let Some(existing) = oci_cache.load_ready(key, normalized_ref)
    {
        return Ok(existing);
    }
    swap_oci_cache_dir(&oci_cache.staging_root, target_dir, &final_dir, key, seq)?;
    let erofs_layer_disks = admit_image_erofs_layers(
        &final_dir,
        &oci_cache.erofs_cache,
        &sealed_record.erofs_layers,
    )?;
    tracing::info!(
        image = %sealed_record.image_reference,
        build_id = %sealed_record.build_id,
        erofs_layers = erofs_layer_disks.len(),
        promoted_erofs_layers,
        key = %&key[..12.min(key.len())],
        "cached sealed root-owned custom OCI image disk on metal node"
    );
    oci_cache.record_ready_ref(key, sealed_record.image_reference.clone());
    let _ = oci_cache.record_and_evict(key);
    Ok(CachedOciImage {
        cache_dir: final_dir,
        image_ref: sealed_record.image_reference,
        build_id: sealed_record.build_id,
        erofs_layer_disks,
    })
}

/// Verify and seal a freshly captured golden snapshot staging directory before
/// publishing it into `golden_root`: rejects symlinks, hardlinks (`nlink != 1`),
/// and unexpected top-level entries, then reclaims ownership to `target_owner`
/// (`Some((0, 0))` in production) and seals permissions (`0500` dirs / `0400` files)
/// via pinned file descriptors.
fn seal_golden_snapshot_dir_for_publish(
    tmp_out: &Path,
    target_owner: Option<(u32, u32)>,
) -> Result<SealedGoldenSnapshotHandle, WorkerError> {
    let (_dir_fd, seen) = crate::fs_guard::seal_dir_tree_fd(
        tmp_out,
        target_owner,
        0o500,
        0o400,
        true,
        Some(&[GOLDEN_MANIFEST_FILE, "vmm", "disks"]),
    )?;
    if !seen.contains(GOLDEN_MANIFEST_FILE) || !seen.contains("vmm") || !seen.contains("disks") {
        return Err(WorkerError::Vmm(
            "golden snapshot staging dir missing required manifest.json, vmm, or disks".into(),
        ));
    }
    // Seal `vmm/memory-ranges` as `0o444` (still owned by `target_owner`,
    // unwritable by any unprivileged VM UID) so per-VM golden restores can
    // hardlink and `MAP_PRIVATE`-share the sealed memory file directly without
    // cloning or fsync (#8109).
    let mem_path = tmp_out.join("vmm").join("memory-ranges");
    if mem_path.exists() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mem_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&mem_path)
            .map_err(WorkerError::Io)?;
        mem_file
            .set_permissions(fs::Permissions::from_mode(0o444))
            .map_err(WorkerError::Io)?;
    }
    // Verify `config.json` and `state.json` SHA-256 + `memory-ranges` length
    // once at seal time after ownership/mode sealing so every subsequent
    // golden fork validates the immutable seal handle in O(1) (#8841).
    verify_sealed_golden_snapshot_handle(tmp_out).map_err(|err| {
        WorkerError::Vmm(format!(
            "golden snapshot integrity verification failed at seal time: {err}"
        ))
    })
}

fn reset_staged_oci_image_disks_dir(
    engine_root: &Path,
    expected_uid: u32,
) -> Result<(), WorkerError> {
    use std::os::unix::fs::MetadataExt as _;

    let image_disks_dir = engine_root.join("image-disks");
    let meta = match fs::symlink_metadata(&image_disks_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(WorkerError::Vmm(format!(
                "lstat {}: {err}",
                image_disks_dir.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WorkerError::Vmm(format!(
            "refusing to reset non-directory {}",
            image_disks_dir.display()
        )));
    }
    let euid = crate::fs_guard::current_euid();
    let owner_uid = meta.uid();
    if owner_uid != euid && owner_uid != expected_uid {
        return Err(WorkerError::Vmm(format!(
            "refusing to reset {}: owned by unexpected uid {owner_uid} (expected {euid} or {expected_uid})",
            image_disks_dir.display()
        )));
    }
    fs::remove_dir_all(&image_disks_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "remove stale staged OCI directory {}: {err}",
            image_disks_dir.display()
        ))
    })
}

pub(crate) fn stage_cached_oci_image_into_engine_root(
    cached: &CachedOciImage,
    engine_root: &Path,
    uid: u32,
    gid: u32,
) -> Result<(PathBuf, Vec<PathBuf>), WorkerError> {
    // On restart into an existing `engine_root`, `<engine_root>/image-disks`
    // is already owned by the VM's unprivileged `uid` from the previous boot,
    // which causes `ensure_private_dir` (requiring `euid`) to reject it.
    // Removing the read-only staged directory first also prevents any stale
    // files or symlinks left by the previous run from surviving a restart.
    reset_staged_oci_image_disks_dir(engine_root, uid)?;
    let (custom_dir, mut created_paths) =
        stage_custom_oci_image_disk(&cached.cache_dir, engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "stage cached OCI image {} -> {}: {err}",
                cached.cache_dir.display(),
                engine_root.display()
            ))
        })?;
    let (staged_erofs_layers, erofs_created) =
        stage_erofs_layer_disks(&cached.erofs_layer_disks, engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "stage cached EROFS layers into {}: {err}",
                engine_root.display()
            ))
        })?;
    created_paths.extend(erofs_created);
    for path in &created_paths {
        crate::fs_guard::chown_no_follow_if_root(path, uid, gid)
            .map_err(|err| WorkerError::Vmm(format!("fchown {}: {err}", path.display())))?;
    }
    Ok((custom_dir, staged_erofs_layers))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreseedWarmupOutcome {
    pub(crate) golden_enqueued: usize,
    pub(crate) warm_targets_registered: usize,
    pub(crate) warm_targets_deferred_admission: usize,
    pub(crate) warm_targets_skipped_lru_full: usize,
}

impl PreseedWarmupOutcome {
    pub(crate) fn any_activity(self) -> bool {
        self.golden_enqueued > 0
            || self.warm_targets_registered > 0
            || self.warm_targets_deferred_admission > 0
            || self.warm_targets_skipped_lru_full > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreseedWarmSkip {
    LruFull,
    AdmissionBackoff,
}

type GoldenCaptureJob = (WarmPoolShape, String, Option<CachedOciImage>, bool);

struct GoldenSnapshotState {
    golden_root: PathBuf,
    staging_root: PathBuf,
    uid_base: u32,
    next_seq: AtomicU64,
    queue: Mutex<VecDeque<GoldenCaptureJob>>,
    in_flight: Mutex<HashSet<String>>,
    active_restores: ActiveKeyLeases,
    lru: Mutex<BoundedLruKeys>,
    ready_refs: Mutex<HashMap<String, String>>,
    sealed_handles: SealedGoldenHandleCache,
    capture_notify: Notify,
}

/// Returns `true` when `manifest` is a published default-workspace golden
/// snapshot whose `image_disk` no longer matches `(expected_disk_id,
/// expected_build_id)`. Custom OCI golden snapshots (keyed by
/// `CUSTOM_IMAGE_DISK_ID_SENTINEL`) are independent of the host's default
/// published workspace disk and are never treated as stale by this check.
fn is_golden_manifest_stale_for_workspace_disk(
    manifest: &GoldenSnapshotManifest,
    expected_disk_id: &str,
    expected_build_id: &str,
) -> bool {
    if expected_disk_id.is_empty() || expected_build_id.is_empty() {
        return false;
    }
    match manifest.image_disk.as_ref() {
        Some(disk) if disk.image_disk_id == CUSTOM_IMAGE_DISK_ID_SENTINEL => false,
        Some(disk) => disk.image_disk_id != expected_disk_id || disk.build_id != expected_build_id,
        None => true,
    }
}

/// Returns `true` when a golden restore or standby error indicates a stale
/// workspace image disk build mismatch or corrupt/unusable golden snapshot.
fn is_stale_workspace_disk_or_golden_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    (lower.contains("image disk")
        && (lower.contains("was rebuilt")
            || lower.contains("unusable")
            || lower.contains("restores only onto the build it was taken on")
            || (lower.contains("this vm checkpoint was taken ")
                && lower.contains("and this boot names "))))
        || lower.contains("golden snapshot key does not match")
        || (lower.contains("golden snapshot")
            && (lower.contains("mismatch")
                || lower.contains("corrupt")
                || lower.contains("seal")
                || lower.contains("integrity")
                || lower.contains("unusable")))
}

impl GoldenSnapshotState {
    #[cfg(test)]
    fn new(
        golden_root: PathBuf,
        staging_root: PathBuf,
        uid_base: u32,
        max_dynamic_entries: usize,
    ) -> Self {
        Self::new_for_workspace_disk(
            golden_root,
            staging_root,
            uid_base,
            max_dynamic_entries,
            None,
            None,
            None,
        )
    }

    fn new_for_workspace_disk(
        golden_root: PathBuf,
        staging_root: PathBuf,
        uid_base: u32,
        max_dynamic_entries: usize,
        expected_image_disk_id: Option<&str>,
        expected_image_disk_build_id: Option<&str>,
        dm_thin: Option<&crate::dm_thin::DmThinPool>,
    ) -> Self {
        let state = Self {
            golden_root,
            staging_root,
            uid_base,
            next_seq: AtomicU64::new(0),
            queue: Mutex::new(VecDeque::new()),
            in_flight: Mutex::new(HashSet::new()),
            active_restores: ActiveKeyLeases::default(),
            lru: Mutex::new(BoundedLruKeys::new(max_dynamic_entries)),
            ready_refs: Mutex::new(HashMap::new()),
            sealed_handles: SealedGoldenHandleCache::default(),
            capture_notify: Notify::new(),
        };
        let (rehydrated, evicted_stale) = state.rehydrate_from_disk(
            expected_image_disk_id,
            expected_image_disk_build_id,
            dm_thin,
        );
        if evicted_stale > 0 {
            tracing::info!(
                golden_root = %state.golden_root.display(),
                evicted_stale,
                rehydrated_entries = rehydrated,
                expected_image_disk_build_id = expected_image_disk_build_id.unwrap_or(""),
                "evicted stale golden snapshots matching outdated workspace image disk build_id"
            );
        } else if rehydrated > 0 {
            tracing::info!(
                golden_root = %state.golden_root.display(),
                rehydrated_entries = rehydrated,
                "rehydrated golden snapshot LRU from disk"
            );
        }
        state
    }

    fn rehydrate_from_disk(
        &self,
        expected_image_disk_id: Option<&str>,
        expected_image_disk_build_id: Option<&str>,
        dm_thin: Option<&crate::dm_thin::DmThinPool>,
    ) -> (usize, usize) {
        let mut discovered_refs = HashMap::new();
        let mut stale_keys = Vec::new();
        let strict_workspace_check =
            expected_image_disk_id.is_some() && expected_image_disk_build_id.is_some();
        let keys = scan_rehydratable_cache_dirs(&self.golden_root, |key, dir| {
            let manifest_path = dir.join(GOLDEN_MANIFEST_FILE);
            if !manifest_path.is_file() {
                if strict_workspace_check {
                    stale_keys.push(key.to_owned());
                }
                return false;
            }
            let manifest = fs::read(&manifest_path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<GoldenSnapshotManifest>(&raw).ok());
            match manifest {
                Some(manifest) => {
                    if let (Some(disk_id), Some(build_id)) =
                        (expected_image_disk_id, expected_image_disk_build_id)
                        && is_golden_manifest_stale_for_workspace_disk(&manifest, disk_id, build_id)
                    {
                        stale_keys.push(key.to_owned());
                        return false;
                    }
                    if !manifest.workspace_image.trim().is_empty() {
                        discovered_refs.insert(key.to_owned(), manifest.workspace_image);
                    }
                    true
                }
                None if strict_workspace_check => {
                    stale_keys.push(key.to_owned());
                    false
                }
                None => true,
            }
        });
        let evicted_stale = stale_keys.len();
        for stale_key in &stale_keys {
            let dir = self.snapshot_dir(stale_key);
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&dir);
            if let Some(pool) = dm_thin
                && let Err(err) = pool.remove_golden_volume(stale_key)
            {
                tracing::warn!(
                    key = %&stale_key[..12.min(stale_key.len())],
                    error = %err,
                    "remove stale golden dm-thin LV during startup rehydration failed"
                );
            }
        }
        let evicted = {
            let mut lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            lru.rehydrate_oldest_first(keys);
            lru.evict_excess(&HashSet::new())
        };
        for evicted_key in &evicted {
            discovered_refs.remove(evicted_key);
            let dir = self.snapshot_dir(evicted_key);
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&dir);
            if let Some(pool) = dm_thin {
                let _ = pool.remove_golden_volume(evicted_key);
            }
        }
        {
            let mut refs = self
                .ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            refs.extend(discovered_refs);
            for evicted_key in &evicted {
                refs.remove(evicted_key);
            }
        }
        let retained = self
            .lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        (retained, evicted_stale)
    }

    /// Evict a single golden snapshot from in-memory caches and disk so a
    /// stale or corrupt entry cannot cause repeated standby/restore failures.
    fn invalidate(&self, key: &str) -> bool {
        self.sealed_handles.remove(key);
        self.lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        self.ready_refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        let dir = self.snapshot_dir(key);
        if fs::symlink_metadata(&dir).is_err() {
            return false;
        }
        let evicting = self.golden_root.join(format!(
            ".evicting-{}-{}",
            &key[..12.min(key.len())],
            uuid::Uuid::new_v4().simple()
        ));
        let target = if fs::rename(&dir, &evicting).is_ok() {
            evicting
        } else {
            dir
        };
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&target);
        true
    }

    fn record_ready_ref(&self, key: &str, workspace_image: String) {
        if !workspace_image.trim().is_empty() {
            self.ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key.to_owned(), workspace_image);
        }
    }

    fn ready_image_refs_mru(&self) -> Vec<String> {
        let keys: Vec<String> = {
            let lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            lru.iter_mru_first().map(str::to_owned).collect()
        };
        let refs = self
            .ready_refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.into_iter()
            .filter_map(|key| refs.get(&key).cloned())
            .collect()
    }

    fn acquire_restore_lease(&self, key: &str) -> ActiveKeyLeaseGuard<'_> {
        self.active_restores.acquire(key)
    }

    fn evict_one_for_pressure(&self) -> Option<(String, u64)> {
        // Lock ordering invariant: `in_flight` -> `active_restores` -> `lru`.
        let key = {
            let mut protected = self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            self.active_restores.extend_protected(&mut protected);
            self.lru
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .evict_one_lru(&protected)?
        };
        self.sealed_handles.remove(&key);
        self.ready_refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        let dir = self.snapshot_dir(&key);
        let bytes = dir_disk_bytes_no_follow(&dir);
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
        Some((key, bytes))
    }

    fn snapshot_dir(&self, key: &str) -> PathBuf {
        self.golden_root.join(key)
    }

    fn has_ready(&self, key: &str) -> bool {
        self.snapshot_dir(key).join(GOLDEN_MANIFEST_FILE).is_file()
    }

    fn touch(&self, key: &str) {
        self.lru
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .touch(key);
    }

    fn evict_and_keep_set(&self) -> (Vec<String>, BTreeSet<String>) {
        // Lock ordering invariant: `in_flight` -> `active_restores` -> `lru`.
        let mut protected = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.active_restores.extend_protected(&mut protected);
        let mut lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
        let evicted = lru.evict_excess(&protected);
        let keep = lru.keep_set(&protected);
        for key in &evicted {
            self.sealed_handles.remove(key);
        }
        if !evicted.is_empty() {
            let mut refs = self
                .ready_refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for key in &evicted {
                refs.remove(key);
            }
        }
        (evicted, keep)
    }

    /// Enqueue a background golden capture for `(shape, key)` if not already
    /// cached on disk or in flight. Returns `true` if newly enqueued.
    fn enqueue_capture(
        &self,
        shape: WarmPoolShape,
        key: String,
        custom: Option<CachedOciImage>,
        nested_kvm: bool,
    ) -> bool {
        self.enqueue_capture_with_pin(shape, key, custom, nested_kvm, false)
    }

    fn enqueue_capture_with_pin(
        &self,
        shape: WarmPoolShape,
        key: String,
        custom: Option<CachedOciImage>,
        nested_kvm: bool,
        pinned: bool,
    ) -> bool {
        {
            let mut lru = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
            if pinned {
                lru.pin(key.clone());
            } else {
                lru.touch(&key);
            }
        }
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
            .push_back((shape, key, custom, nested_kvm));
        self.capture_notify.notify_one();
        true
    }
}

struct ActiveHostedVm {
    child: SupervisorChild,
    vmm_pid: u32,
    vsock_root: PathBuf,
    vsock_socket: PathBuf,
    owner_uid: u32,
    live: Arc<SupervisorLiveBridge>,
    has_attached_volumes: bool,
}

struct AdoptedHostedVm {
    metadata: crate::holder_client::HolderVmMetadata,
    vmm_pid: u32,
    vsock_root: PathBuf,
    vsock_socket: PathBuf,
    owner_uid: u32,
    live: Option<Arc<SupervisorLiveBridge>>,
}

impl Drop for AdoptedHostedVm {
    fn drop(&mut self) {
        if let Some(live) = self.live.take() {
            live.abort_reader();
        }
    }
}

fn verify_supervisor_socket_path(
    engine_root: &Path,
    uid_socket_root: &Path,
    expected_uid: u32,
    candidate: &Path,
) -> Result<(PathBuf, PathBuf), WorkerError> {
    if candidate.starts_with(engine_root) {
        let checked = crate::fs_guard::verify_path_within_root_no_symlinks(engine_root, candidate)?;
        return Ok((engine_root.to_path_buf(), checked));
    }
    if candidate.starts_with(uid_socket_root) {
        let root_meta = fs::symlink_metadata(uid_socket_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "stat per-UID socket root {}: {err}",
                uid_socket_root.display()
            ))
        })?;
        if !root_meta.file_type().is_dir() {
            return Err(WorkerError::Vmm(format!(
                "per-UID socket root {} is not a real directory",
                uid_socket_root.display()
            )));
        }
        use std::os::unix::fs::MetadataExt as _;
        if root_meta.uid() != expected_uid {
            return Err(WorkerError::Vmm(format!(
                "per-UID socket root {} owned by uid {}, expected {expected_uid}",
                uid_socket_root.display(),
                root_meta.uid()
            )));
        }
        if root_meta.mode() & 0o077 != 0 {
            return Err(WorkerError::Vmm(format!(
                "per-UID socket root {} has non-private mode {:o}",
                uid_socket_root.display(),
                root_meta.mode() & 0o777
            )));
        }
        let checked =
            crate::fs_guard::verify_path_within_root_no_symlinks(uid_socket_root, candidate)?;
        return Ok((uid_socket_root.to_path_buf(), checked));
    }
    Err(WorkerError::Vmm(format!(
        "path {} escapes confined roots {} and {}",
        candidate.display(),
        engine_root.display(),
        uid_socket_root.display()
    )))
}

fn validate_supervisor_ready(
    engine_root: &Path,
    uid_socket_base: &Path,
    owner_uid: u32,
    pid: u32,
    api_socket: &Path,
    vsock_socket: &Path,
    verify_local_pid: bool,
) -> Result<(PathBuf, PathBuf, PathBuf), WorkerError> {
    let expected_uid = if crate::fs_guard::is_effective_root() {
        owner_uid
    } else {
        crate::fs_guard::current_euid()
    };
    let uid_socket_root = uid_socket_base.join(format!("cw-{expected_uid}"));
    let (_api_root, checked_api) =
        verify_supervisor_socket_path(engine_root, &uid_socket_root, expected_uid, api_socket)?;
    let (vsock_root, checked_vsock) =
        verify_supervisor_socket_path(engine_root, &uid_socket_root, expected_uid, vsock_socket)?;
    if verify_local_pid {
        crate::fs_guard::verify_pid_uid(pid, expected_uid)?;
    }
    Ok((checked_api, checked_vsock, vsock_root))
}

/// Removes the per-VM `<uid_socket_base>/cw-<uid>` socket root directory
/// synchronously after the supervisor has exited and before its UID slot is
/// released.
///
/// Only runs when effective root (where each VM owns an exclusive UID slot);
/// non-root runs share the caller's UID across tests and processes.
fn cleanup_uid_socket_root(uid_socket_base: &Path, owner_uid: u32) {
    if !crate::fs_guard::is_effective_root() {
        return;
    }
    cleanup_uid_socket_root_in(uid_socket_base, owner_uid);
}

fn cleanup_uid_socket_root_in(temp_dir: &Path, owner_uid: u32) {
    let path = temp_dir.join(format!("cw-{owner_uid}"));
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                owner_uid,
                error = %err,
                "failed to inspect per-UID socket root during teardown"
            );
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        tracing::warn!(
            path = %path.display(),
            owner_uid,
            "refusing to remove non-directory or symlink at per-UID socket root"
        );
        return;
    }
    if meta.uid() != owner_uid {
        tracing::warn!(
            path = %path.display(),
            owner_uid,
            actual_uid = meta.uid(),
            "refusing to remove per-UID socket root with unexpected owner"
        );
        return;
    }
    if let Err(err) = fs::remove_dir_all(&path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %path.display(),
            owner_uid,
            error = %err,
            "failed to remove per-UID socket root during teardown"
        );
    }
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
    /// Capabilities probed once from the staged `pod-runtime` `cw` binary
    /// (`cw __hosted-capabilities`). Fails closed (`inline_bind_async_access =
    /// false`) on pre-#8707 `pod-runtime` images so inline binding is never
    /// delivered to a guest daemon that would skip tailnet grant fetch.
    guest_capabilities: Arc<
        tokio::sync::OnceCell<codewire_vmm_guest_probe::hosted_control::HostedGuestCapabilities>,
    >,
    vms: Mutex<HashMapEntry>,
    bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry,
    /// Tracks each VM's short `<state_root>/r/<slot>` directory across
    /// `stop` -> `start` cycles so `destroy` always cleans it up with 0 leaks.
    engine_roots: Mutex<HashMap<String, (PathBuf, u32)>>,
    /// Tracks claimed warm-pool standby `UidSlot`s until the owning VM's
    /// per-VM cgroup teardown finishes (`on_vm_cgroup_destroyed`), ensuring
    /// standby UIDs are never reused while a claimed VM is live or across
    /// `stop` -> `start` cycles, and are quarantined if cgroup teardown fails.
    standby_uid_slots: Mutex<HashMap<String, crate::uid_pool::UidSlot>>,
    cgroups: Mutex<Option<Arc<dyn crate::cgroup::CgroupManager>>>,
    runtime_logs: Arc<RuntimeLogStore>,
    vm_logs: Arc<crate::vm_logs::VmLogStore>,
    warm_pool: Option<Arc<WarmPoolState>>,
    warm_pool_metrics: Mutex<Option<Arc<crate::warm_pool_metrics::WarmPoolMetrics>>>,
    memory_budget: Mutex<Option<crate::memory_budget::WorkerMemoryBudget>>,
    golden_snapshots: Option<GoldenSnapshotState>,
    dm_thin: Option<Arc<crate::dm_thin::DmThinPool>>,
    oci_image_cache: Arc<OciImageCacheState>,
    golden_pull_vm: GoldenPullVmState,
    oci_preseed: OciPreseedState,
    nvme_evictor: Mutex<Option<Arc<NvmePressureEvictor>>>,
    holder: Option<Arc<crate::holder_client::HolderBridge>>,
    runtime_cache_state: Option<Arc<crate::runtime_cache::HostedRuntimeCacheState>>,
    workspace_image_cache: Option<crate::workspace_image_cache::WorkspaceImageCache>,
    adopted_vms: Mutex<HashMap<String, AdoptedHostedVm>>,
    /// Per-`vm_id` async teardown completion handles registered by uncommitted
    /// `SupervisorChild::drop` so `ProvisioningGuard::drop` defers
    /// `VolumeStore::detach_all_for_vm` until the dying VMM exits.
    aborted_launch_teardowns: crate::hosted_guest_launcher::AbortedLaunchTeardownMap,
    /// Host/Pod outbound network interface (e.g. `eth0`) used for per-VM
    /// UID-scoped kernel TC egress policing (`TC_H_CLSACT_EGRESS`).
    egress_interface: Option<String>,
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

        let hosted_env = collect_hosted_passthrough_env(|key| std::env::var(key).ok());
        let oci_mirror_addr = read_oci_mirror_addr(|key| std::env::var(key).ok());

        let inline_binding_pubkey = std::env::var("CW_METAL_EPOCH_VERIFIER_PUBKEY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        let dm_thin = crate::dm_thin::DmThinPool::from_env()
            .map_err(|err| anyhow!("configure dm-thin pool: {err}"))?
            .map(Arc::new);
        let disk_io_limits = crate::dm_thin::parse_disk_io_limits_from_env()
            .map_err(|err| anyhow!("configure disk IO limits: {err}"))?;
        let disk_rate_limiter = codewire_local_vmm::cloud_hypervisor::DiskRateLimiter::new(
            disk_io_limits.max_bw_bytes_per_sec,
            disk_io_limits.max_iops,
            disk_io_limits.refill_time_ms,
        )
        .map_err(|err| anyhow!("build Cloud Hypervisor disk rate limiter: {err}"))?;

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
            oci_mirror_addr,
            pre_admitted_runtime: None,
            inline_binding_pubkey,
            disk_rate_limiter: Some(disk_rate_limiter),
            hotplug_volumes_dir: None,
            host_tailnet_enabled: crate::direct_udp::DirectUdpConfig::from_env_lookup(|key| {
                std::env::var(key).ok()
            })
            .ok()
            .flatten()
            .is_some(),
            use_wirevm: false,
        };
        resolve_metal_oci_mirror_addr(&config)
            .map_err(|err| anyhow!("configure OCI mirror address: {err}"))?;
        let base_uid = std::env::var("CW_METAL_UID_BASE")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_UID_BASE);
        let cpu_burst_max_vcpus = std::env::var("CW_METAL_CPU_BURST_MAX_VCPUS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0);
        if cpu_burst_max_vcpus > 0 {
            tracing::warn!(
                configured_cpu_burst_max_vcpus = cpu_burst_max_vcpus,
                "CW_METAL_CPU_BURST_MAX_VCPUS is ignored for warm-pool and golden-snapshot shapes; enforcing exact requested vCPUs"
            );
        }
        let oci_preseed =
            OciPreseedState::new(OciPreseedConfig::from_lookup(|key| std::env::var(key).ok()));
        let universal_enabled = dm_thin.is_none();
        let warm_pool = match std::env::var(CW_METAL_WARM_POOL_SHAPES_ENV) {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed = parse_warm_pool_shapes(raw.trim())?;
                let targets = collapse_universal_warm_pool_targets(
                    parsed,
                    universal_enabled,
                    MAX_WARM_POOL_TOTAL,
                );
                if targets.is_empty() {
                    None
                } else {
                    let max_memory_mib = match std::env::var(CW_METAL_WARM_POOL_MAX_MEMORY_MIB_ENV)
                    {
                        Ok(raw) => {
                            crate::memory_budget::WarmPoolMemoryCap::parse_max_memory_mib(&raw)
                                .map_err(|msg| {
                                    anyhow!("{CW_METAL_WARM_POOL_MAX_MEMORY_MIB_ENV}: {msg}")
                                })?
                        }
                        Err(_) => None,
                    };
                    let max_memory_percent =
                        match std::env::var(CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT_ENV) {
                            Ok(raw) => {
                                crate::memory_budget::WarmPoolMemoryCap::parse_max_memory_percent(
                                    &raw,
                                )
                                .map_err(|msg| {
                                    anyhow!("{CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT_ENV}: {msg}")
                                })?
                            }
                            Err(_) => None,
                        };
                    let memory_cap = crate::memory_budget::WarmPoolMemoryCap {
                        max_memory_mib,
                        max_memory_percent,
                    };
                    let cow_working_set_mib = match std::env::var(
                        crate::memory_budget::CW_METAL_WARM_POOL_IDLE_COW_MIB_ENV,
                    ) {
                        Ok(raw) => {
                            crate::memory_budget::parse_warm_standby_cow_working_set_mib(&raw)
                                .map_err(|msg| {
                                    anyhow!(
                                        "{}: {msg}",
                                        crate::memory_budget::CW_METAL_WARM_POOL_IDLE_COW_MIB_ENV
                                    )
                                })?
                                .unwrap_or(
                                    crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
                                )
                        }
                        Err(_) => crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
                    };
                    let required_preseed_warm_targets = oci_preseed
                        .config
                        .expected_golden_warm_target_count(&targets);
                    let oci_lru_max = resolve_oci_warm_standby_max(
                        std::env::var(CW_METAL_OCI_WARM_STANDBY_MAX_ENV)
                            .ok()
                            .as_deref(),
                        required_preseed_warm_targets,
                    );
                    let oci_lru_ttl_secs = std::env::var(CW_METAL_OCI_WARM_STANDBY_TTL_SECS_ENV)
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(DEFAULT_OCI_WARM_STANDBY_TTL_SECS)
                        .clamp(10, MAX_OCI_WARM_STANDBY_TTL_SECS);
                    let uid_reuse_cooldown_secs = std::env::var("CW_METAL_UID_REUSE_COOLDOWN_SECS")
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(crate::uid_pool::DEFAULT_UID_REUSE_COOLDOWN.as_secs());
                    let warm_uid_pool = crate::uid_pool::UidPool::new_with_cooldown(
                        base_uid.saturating_add(WARM_POOL_UID_OFFSET),
                        WARM_POOL_UID_CAPACITY,
                        Duration::from_secs(uid_reuse_cooldown_secs),
                    )
                    .map_err(|err| anyhow!("initialize warm-pool UID pool: {err}"))?;
                    let refill_concurrency = parse_warm_pool_refill_concurrency(
                        std::env::var(CW_METAL_WARM_POOL_REFILL_CONCURRENCY_ENV)
                            .ok()
                            .as_deref(),
                    );
                    Some(Arc::new(WarmPoolState {
                        targets,
                        universal_enabled,
                        memory_cap,
                        cow_working_set_mib,
                        ready: Mutex::new(HashMap::new()),
                        in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
                        in_flight_standbys: Mutex::new(HashMap::new()),
                        refill_semaphore: Arc::new(tokio::sync::Semaphore::new(refill_concurrency)),
                        in_flight_done: Notify::new(),
                        oci_lru_max,
                        oci_lru_ttl: Duration::from_secs(oci_lru_ttl_secs),
                        oci_targets: Mutex::new(VecDeque::new()),
                        paused: std::sync::atomic::AtomicBool::new(false),
                        refill_notify: Notify::new(),
                        uid_pool: Arc::new(warm_uid_pool),
                        next_seq: AtomicU64::new(0),
                    }))
                }
            }
            _ => None,
        };
        let required_preseed_golden = oci_preseed.config.expected_golden_warm_target_count(
            warm_pool
                .as_ref()
                .map(|pool| pool.targets.as_slice())
                .unwrap_or(&[]),
        );
        let golden_max_entries = parse_bounded_cache_max(
            std::env::var(CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES_ENV)
                .ok()
                .as_deref(),
            DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES.max(required_preseed_golden),
            MAX_GOLDEN_SNAPSHOT_MAX_ENTRIES,
        );
        let golden_snapshots = parse_auto_golden_snapshot_enabled(
            std::env::var(CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV)
                .ok()
                .as_deref(),
        )
        .then(|| {
            GoldenSnapshotState::new_for_workspace_disk(
                state_root.join("golden"),
                state_root.join("golden-staging"),
                base_uid.saturating_add(GOLDEN_UID_OFFSET),
                golden_max_entries,
                Some(&config.image_disk_id),
                Some(&config.image_disk_build_id),
                dm_thin.as_deref(),
            )
        });
        let oci_cache_max_entries = parse_bounded_cache_max(
            std::env::var(CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES_ENV)
                .ok()
                .as_deref(),
            DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
            MAX_OCI_IMAGE_CACHE_MAX_ENTRIES,
        );
        let erofs_cache_max_entries = parse_bounded_cache_max(
            std::env::var(CW_METAL_EROFS_CACHE_MAX_ENTRIES_ENV)
                .ok()
                .as_deref(),
            codewire_local_vmm::erofs_cache::DEFAULT_MAX_EROFS_CACHE_ENTRIES,
            codewire_local_vmm::erofs_cache::MAX_EROFS_CACHE_ENTRIES_CAP,
        );
        let erofs_cache_max_bytes = parse_bounded_cache_bytes(
            std::env::var(CW_METAL_EROFS_CACHE_MAX_BYTES_ENV)
                .ok()
                .as_deref(),
            codewire_local_vmm::erofs_cache::DEFAULT_MAX_EROFS_CACHE_BYTES,
            MIN_EROFS_CACHE_MAX_BYTES,
            MAX_EROFS_CACHE_MAX_BYTES,
        );
        let oci_image_cache = Arc::new(OciImageCacheState::new_with_erofs_limits(
            state_root.join("oci-images"),
            state_root.join("oci-images-staging"),
            base_uid.saturating_add(OCI_PULL_UID_OFFSET),
            oci_cache_max_entries,
            erofs_cache_max_entries,
            erofs_cache_max_bytes,
        ));
        let golden_pull_vm = GoldenPullVmState::new(
            state_root.join("golden-pull-vm"),
            state_root.join("golden-pull-vm-staging"),
            GoldenPullVmConfig::from_env(),
        );
        Ok(Some(Self {
            state_root,
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool,
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(None),
            golden_snapshots,
            dm_thin,
            oci_image_cache,
            golden_pull_vm,
            oci_preseed,
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: crate::net_egress::linux::discover_default_egress_interface(),
        }))
    }

    /// Override the host/Pod outbound network interface used by
    /// [`VmmBackend::tap_interface`] for per-VM UID-scoped TC egress policing.
    pub fn with_egress_interface(mut self, ifname: Option<String>) -> Self {
        self.egress_interface = ifname.filter(|s| !s.trim().is_empty());
        self
    }

    /// Return the configured host/Pod outbound network interface, if any.
    pub fn egress_interface(&self) -> Option<&str> {
        self.egress_interface.as_deref()
    }

    /// Stage this backend's guest runtime artifacts (`runtime_root` + `cw`) and
    /// worker/supervisor + VMM shim binaries into content-addressed
    /// `<state_root>/runtime-cache/<sha256>/` directories, switching
    /// `config.runtime_root` and `config.cw_binary` to the sealed shared paths
    /// and pinning both digests against GC (#8109).
    pub fn stage_into_runtime_cache(
        &mut self,
    ) -> Result<Arc<crate::runtime_cache::HostedRuntimeCacheState>, WorkerError> {
        let exe = std::env::current_exe()
            .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
        let (shim_path, is_standalone_shim) =
            crate::hosted_guest_launcher::resolve_vmm_shim_binary(&exe);
        let standalone_shim = is_standalone_shim.then_some(shim_path.as_path());
        let state = Arc::new(crate::runtime_cache::HostedRuntimeCacheState::stage(
            &self.state_root,
            &self.config.runtime_root,
            Some(&self.config.cw_binary),
            &exe,
            standalone_shim,
        )?);
        self.apply_runtime_cache_state(Arc::clone(&state));
        Ok(state)
    }

    /// Attach a pre-staged [`crate::runtime_cache::HostedRuntimeCacheState`].
    pub fn with_runtime_cache_state(
        mut self,
        state: Arc<crate::runtime_cache::HostedRuntimeCacheState>,
    ) -> Self {
        self.apply_runtime_cache_state(state);
        self
    }

    fn apply_runtime_cache_state(
        &mut self,
        state: Arc<crate::runtime_cache::HostedRuntimeCacheState>,
    ) {
        self.config.runtime_root = state.staged().guest_runtime.dir.clone();
        self.config.cw_binary = state.staged().guest_runtime.cw_binary.clone();
        self.runtime_cache_state = Some(state);
    }

    /// Active guest runtime-cache digest (`runtime-cache/<sha256>/`), when staged.
    pub fn runtime_artifact_sha256(&self) -> Option<&str> {
        self.runtime_cache_state
            .as_deref()
            .map(crate::runtime_cache::HostedRuntimeCacheState::guest_runtime_sha256)
    }

    /// Active runtime-cache handle holding RAII refcount pins, when staged.
    pub fn runtime_cache_state(
        &self,
    ) -> Option<&Arc<crate::runtime_cache::HostedRuntimeCacheState>> {
        self.runtime_cache_state.as_ref()
    }

    /// Stage the published workspace image disk (`self.config.image_disk_dir`,
    /// e.g. `/image`) into the shared hostPath cache
    /// `<state_root>/workspace-image-cache/<image_disk_id>-<build_id>/` and
    /// point `self.config.image_disk_dir` at the sealed shared directory.
    ///
    /// Required in split-Pod mode (`cw-metal-worker` RollingUpdate +
    /// `cw-metal-vmm-holder` OnDelete) so newly spawned supervisors inside an
    /// un-restarted holder Pod admit the rolled-out `workspace-disk` build ID
    /// instead of hitting `ImageDiskError::BuildMismatch` against the holder's
    /// frozen `/image` mount (#8109).
    pub fn stage_workspace_image_disk(
        &mut self,
    ) -> Result<crate::workspace_image_cache::StagedWorkspaceImage, WorkerError> {
        let cache = crate::workspace_image_cache::WorkspaceImageCache::new(&self.state_root);
        let staged = cache.stage_published(
            &self.config.image_disk_dir,
            &self.config.image_disk_id,
            &self.config.image_disk_build_id,
        )?;
        self.config.image_disk_dir = staged.dir.clone();
        self.workspace_image_cache = Some(cache);
        Ok(staged)
    }

    /// Active workspace-image-cache handle, when staged on shared `state_root`.
    pub fn workspace_image_cache(
        &self,
    ) -> Option<&crate::workspace_image_cache::WorkspaceImageCache> {
        self.workspace_image_cache.as_ref()
    }

    /// Effective workspace image disk directory passed to supervisors.
    pub fn image_disk_dir(&self) -> &Path {
        &self.config.image_disk_dir
    }

    /// Configured published workspace image disk ID (`CW_METAL_IMAGE_DISK_ID`).
    pub fn image_disk_id(&self) -> &str {
        &self.config.image_disk_id
    }

    /// Configured published workspace image disk build ID
    /// (`CW_METAL_IMAGE_DISK_BUILD_ID`).
    pub fn image_disk_build_id(&self) -> &str {
        &self.config.image_disk_build_id
    }

    /// Invalidate and evict a stale or corrupt golden snapshot from memory,
    /// disk, and dm-thin (if configured) without touching running VMs.
    pub fn invalidate_golden_snapshot(&self, key: &str, reason: &str) -> bool {
        let Some(golden) = &self.golden_snapshots else {
            return false;
        };
        let removed = golden.invalidate(key);
        if let Some(pool) = &self.dm_thin
            && let Err(err) = pool.remove_golden_volume(key)
        {
            tracing::warn!(
                key = %&key[..12.min(key.len())],
                error = %err,
                "remove invalidated golden dm-thin LV failed"
            );
        }
        tracing::warn!(
            key = %&key[..12.min(key.len())],
            removed,
            reason,
            "invalidated stale or unusable golden snapshot"
        );
        removed
    }

    /// Attach a [`HolderBridge`](crate::holder_client::HolderBridge) so hosted-guest
    /// workload and warm-standby VMs spawn, adopt, and tear down through
    /// `cw-metal-holder` instead of directly under `cw-metal-worker` (#8109).
    ///
    /// Preserves universal `1c/1G/32G` warm-pool collapsing because holder-backed
    /// claims delegate `UpdateCgroup` RPCs to `cw-metal-holder` strictly before
    /// `PUT /api/v1/vm.resize` hotplugs guest vCPUs, RAM, and disk (#9191, #9192).
    pub fn with_holder(mut self, holder: Arc<crate::holder_client::HolderBridge>) -> Self {
        self.holder = Some(holder);
        if std::env::var_os(crate::net_egress::CW_METAL_NET_EGRESS_IFACE_ENV).is_none() {
            self.egress_interface = None;
        }
        self
    }

    /// Return the configured `cw-metal-holder` bridge, if enabled.
    pub fn holder(&self) -> Option<&Arc<crate::holder_client::HolderBridge>> {
        self.holder.as_ref()
    }

    /// Return the shared per-UID socket base directory (`<holder_socket_dir>/s`)
    /// when `cw-metal-holder` is configured.
    fn holder_uid_socket_base(&self) -> Option<PathBuf> {
        self.holder
            .as_ref()
            .and_then(|holder| holder.shared_uid_socket_base_dir())
    }

    /// Resolve the per-UID socket base directory for a supervisor child:
    /// `<holder_socket_dir>/s` when spawned through `cw-metal-holder`, or
    /// `/tmp` (`std::env::temp_dir()`) when spawned directly inside
    /// `cw-metal-worker`.
    fn uid_socket_base_for_child(&self, child: &SupervisorChild) -> PathBuf {
        if child.holder_metadata().is_some()
            && let Some(base) = self.holder_uid_socket_base()
        {
            return base;
        }
        std::env::temp_dir()
    }

    fn cleanup_uid_socket_root_for_vm(&self, owner_uid: u32, holder_backed: Option<bool>) {
        match holder_backed {
            Some(true) => {
                let base = self
                    .holder_uid_socket_base()
                    .unwrap_or_else(std::env::temp_dir);
                cleanup_uid_socket_root(&base, owner_uid);
            }
            Some(false) => {
                cleanup_uid_socket_root(&std::env::temp_dir(), owner_uid);
            }
            None => {
                cleanup_uid_socket_root(&std::env::temp_dir(), owner_uid);
                if let Some(base) = self.holder_uid_socket_base() {
                    cleanup_uid_socket_root(&base, owner_uid);
                }
            }
        }
    }

    /// Attach the worker's cgroup v2 manager so warm-pool standbys boot inside
    /// dedicated per-standby cgroup leaves and migrate cleanly on claim.
    pub fn set_cgroup_manager(&self, cgroups: Arc<dyn crate::cgroup::CgroupManager>) {
        *self.cgroups.lock().unwrap_or_else(PoisonError::into_inner) = Some(cgroups);
    }

    /// Configure peer `cw-metal-worker` endpoints for verified mTLS `.erofs`
    /// layer and `record.json` distribution before falling back to local Phase-1
    /// OCI pull VMs.
    pub fn set_peer_erofs_fetcher(&self, fetcher: crate::erofs_peer::PeerErofsFetcher) {
        self.oci_image_cache.set_peer_erofs_fetcher(fetcher);
    }

    /// Attach the worker's NVMe watermark pressure evictor so OCI pulls and
    /// golden snapshot captures trigger pre-admission eviction when above the
    /// high watermark (#9039).
    pub fn set_nvme_evictor(&self, evictor: Arc<NvmePressureEvictor>) {
        *self
            .nvme_evictor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(evictor);
    }

    /// Register this backend's EROFS layer cache (Tier 2), OCI image cache
    /// (Tier 3), and golden snapshot cache (Tier 4) with `evictor`.
    pub fn register_nvme_eviction_tiers(self: &Arc<Self>, evictor: &NvmePressureEvictor) {
        struct HostedBackendTier {
            backend: Arc<HostedGuestVmmBackend>,
            tier: NvmeEvictionTier,
        }
        impl NvmeCacheEvictionTier for HostedBackendTier {
            fn tier(&self) -> NvmeEvictionTier {
                self.tier
            }
            fn backing_root(&self) -> Option<PathBuf> {
                match self.tier {
                    NvmeEvictionTier::ErofsLayers => {
                        Some(self.backend.oci_image_cache.erofs_layer_cache_dir())
                    }
                    NvmeEvictionTier::OciImages => {
                        Some(self.backend.oci_image_cache.cache_root.clone())
                    }
                    NvmeEvictionTier::GoldenSnapshots => self
                        .backend
                        .golden_snapshots
                        .as_ref()
                        .map(|g| g.golden_root.clone()),
                    NvmeEvictionTier::UffdChunks => None,
                }
            }
            fn evict_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome {
                match self.tier {
                    NvmeEvictionTier::ErofsLayers => self
                        .backend
                        .oci_image_cache
                        .evict_erofs_for_pressure(target_reclaim_bytes),
                    NvmeEvictionTier::OciImages => self
                        .backend
                        .oci_image_cache
                        .evict_oci_images_for_pressure(target_reclaim_bytes),
                    NvmeEvictionTier::GoldenSnapshots => self
                        .backend
                        .evict_golden_snapshots_for_pressure(target_reclaim_bytes),
                    NvmeEvictionTier::UffdChunks => TierEvictionOutcome::default(),
                }
            }
        }
        for tier in [
            NvmeEvictionTier::ErofsLayers,
            NvmeEvictionTier::OciImages,
            NvmeEvictionTier::GoldenSnapshots,
        ] {
            evictor.register_tier(Arc::new(HostedBackendTier {
                backend: Arc::clone(self),
                tier,
            }));
        }
    }

    fn evict_golden_snapshots_for_pressure(
        &self,
        target_reclaim_bytes: u64,
    ) -> TierEvictionOutcome {
        let Some(golden) = &self.golden_snapshots else {
            return TierEvictionOutcome::default();
        };
        let mut evicted_entries = 0usize;
        let mut reclaimed_bytes = 0u64;
        while reclaimed_bytes < target_reclaim_bytes {
            let Some((key, bytes)) = golden.evict_one_for_pressure() else {
                break;
            };
            if let Some(pool) = &self.dm_thin
                && let Err(err) = pool.remove_golden_volume(&key)
            {
                tracing::warn!(
                    key = %&key[..12.min(key.len())],
                    error = %err,
                    "remove pressure-evicted golden dm-thin LV failed"
                );
            }
            evicted_entries = evicted_entries.saturating_add(1);
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        }
        TierEvictionOutcome {
            evicted_entries,
            reclaimed_bytes,
        }
    }

    async fn is_nvme_admission_pressured(&self, trigger: &'static str) -> bool {
        let evictor = self
            .nvme_evictor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match evictor {
            Some(evictor) => {
                evictor
                    .check_and_evict_if_pressured_async(trigger)
                    .await
                    .admission_denied
            }
            None => false,
        }
    }

    async fn check_nvme_pressure(&self, trigger: &'static str) {
        // Best-effort pre-eviction for cache writes; admission gating is enforced separately.
        let _ = self.is_nvme_admission_pressured(trigger).await;
    }

    fn cgroup_manager(&self) -> Option<Arc<dyn crate::cgroup::CgroupManager>> {
        self.cgroups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Attach the worker's memory budget so background warm-pool refills never
    /// overcommit the enclosing Pod/host cgroup memory ceiling.
    pub fn set_memory_budget(&self, budget: crate::memory_budget::WorkerMemoryBudget) {
        *self
            .memory_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(budget);
        if let Some(pool) = &self.warm_pool {
            pool.refill_notify.notify_one();
        }
    }

    /// Whether the warm-pool standby loop is active (both direct-spawn and
    /// `cw-metal-holder` supervised modes).
    fn warm_pool_enabled(&self) -> bool {
        self.warm_pool.is_some()
    }

    /// Attach the worker's warm-pool Prometheus/readiness metrics so `:9461`
    /// and `/v1/readyz` reflect live standby boot outcomes (#8109).
    pub fn set_warm_pool_metrics(&self, metrics: Arc<crate::warm_pool_metrics::WarmPoolMetrics>) {
        let target_total = if self.warm_pool_enabled() {
            self.warm_pool.as_ref().map_or(0_u64, |pool| {
                pool.targets
                    .iter()
                    .map(|t| u64::try_from(t.count).unwrap_or(u64::MAX))
                    .fold(0_u64, u64::saturating_add)
            })
        } else {
            0
        };
        metrics.set_target_total(target_total);
        if self.warm_pool_enabled()
            && let Some(pool) = &self.warm_pool
        {
            let ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
            let total_ready = ready
                .values()
                .map(|q| u64::try_from(q.len()).unwrap_or(u64::MAX))
                .fold(0_u64, u64::saturating_add);
            metrics.set_standby_ready(total_ready);
        }
        *self
            .warm_pool_metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(metrics);
    }

    fn standby_effective_footprint_mib(
        &self,
        standby: &StandbySupervisor,
        guest_memory_mib: u32,
        cow_working_set_mib: u32,
    ) -> u32 {
        let measured_rss_mib = standby
            .standby_cgroup
            .as_ref()
            .and_then(|cg| {
                if let Some(mib) =
                    crate::memory_budget::read_cgroup_dir_memory_current_mib(&cg.path)
                {
                    return Some(mib);
                }
                let stats = self.cgroup_manager()?.read_stats(cg).ok()?;
                if stats.memory_current_bytes == 0 {
                    return None;
                }
                let mib = stats.memory_current_bytes.div_ceil(1024 * 1024);
                Some(u32::try_from(mib).unwrap_or(u32::MAX))
            })
            .or_else(|| {
                let cg_path = standby.child.holder_metadata()?.cgroup_path?;
                let cg_handle = crate::cgroup::CgroupHandle {
                    path: cg_path,
                    cpu_quota_us: u64::from(standby.base_shape.vcpus)
                        .saturating_mul(crate::cgroup::DEFAULT_CPU_PERIOD_US),
                    cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                    memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(guest_memory_mib),
                    pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                };
                let stats = self.cgroup_manager()?.read_stats(&cg_handle).ok()?;
                if stats.memory_current_bytes == 0 {
                    return None;
                }
                let mib = stats.memory_current_bytes.div_ceil(1024 * 1024);
                Some(u32::try_from(mib).unwrap_or(u32::MAX))
            });
        crate::memory_budget::idle_warm_slot_effective_footprint_mib(
            guest_memory_mib,
            crate::memory_budget::proportional_vmm_overhead_mib(guest_memory_mib),
            cow_working_set_mib,
            measured_rss_mib,
        )
    }

    fn ready_warm_pool_memory_mib(
        &self,
        ready: &HashMap<WarmPoolKey, VecDeque<StandbySupervisor>>,
        cow_working_set_mib: u32,
    ) -> u32 {
        ready.iter().fold(0_u32, |acc, (key, queue)| {
            queue.iter().fold(acc, |slot_acc, standby| {
                slot_acc.saturating_add(self.standby_effective_footprint_mib(
                    standby,
                    key.shape.memory_mib,
                    cow_working_set_mib,
                ))
            })
        })
    }

    fn sync_warm_pool_ready_gauge(
        &self,
        ready: &HashMap<WarmPoolKey, VecDeque<StandbySupervisor>>,
    ) {
        let metrics = self
            .warm_pool_metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(metrics) = metrics {
            let total_ready = ready
                .values()
                .map(|q| u64::try_from(q.len()).unwrap_or(u64::MAX))
                .fold(0_u64, u64::saturating_add);
            metrics.set_standby_ready(total_ready);
            let cow_mib = self.warm_pool_cow_working_set_mib();
            let ready_mib = u64::from(self.ready_warm_pool_memory_mib(ready, cow_mib));
            metrics.set_warm_pool_memory_mib(ready_mib);
        }
    }

    fn record_warm_pool_boot_outcome(&self, succeeded: bool) {
        let metrics = self
            .warm_pool_metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(metrics) = metrics {
            if succeeded {
                metrics.record_boot_success();
            } else {
                metrics.record_boot_failure();
            }
        }
    }

    fn can_admit_standby(&self, guest_memory_mib: u32) -> bool {
        let cap = self
            .warm_pool
            .as_ref()
            .map(|pool| pool.memory_cap)
            .unwrap_or_default();
        let budget = self
            .memory_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match budget {
            Some(budget) => {
                let warm_mib = self.warm_pool_memory_mib(budget.per_vm_overhead_mib());
                budget.can_admit_warm_standby(guest_memory_mib, warm_mib, cap)
            }
            None => true,
        }
    }

    /// Start background tasks: warm-pool refill (when `CW_METAL_WARM_POOL_SHAPES`
    /// is configured) and automatic golden snapshot capture (when
    /// `CW_METAL_AUTO_GOLDEN_SNAPSHOT=true`).
    pub fn start_warm_pool(self: &Arc<Self>) {
        if let Some(pool) = &self.warm_pool {
            tracing::info!(
                shapes = ?pool.targets,
                holder_supervised = self.holder.is_some(),
                "cw-metal-worker warm pool enabled"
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
            self.enqueue_startup_golden_snapshots(golden);
            let backend = Arc::clone(self);
            tokio::spawn(async move {
                backend.golden_snapshot_capture_loop().await;
            });
        }
        if self.golden_pull_vm.is_enabled() {
            let pull_cfg = self.golden_pull_vm.config();
            tracing::info!(
                vcpus = pull_cfg.vcpus,
                memory_mib = pull_cfg.memory_mib,
                max_concurrent = pull_cfg.max_concurrent,
                "cw-metal-worker golden-forked Phase-1 OCI pull VM enabled (0 idle RAM)"
            );
            let backend = Arc::clone(self);
            let handle = tokio::spawn(async move {
                backend.golden_pull_vm_capture_loop().await;
            });
            self.golden_pull_vm.set_capture_task(handle);
        }
        if !self.oci_preseed.config.images.is_empty() {
            for image in &self.oci_preseed.config.images {
                let key = OciImageCacheState::key_for(image);
                self.oci_image_cache.pin(&key);
            }
            tracing::info!(
                images = ?self.oci_preseed.config.images,
                refresh_secs = self.oci_preseed.config.refresh_interval.map(|d| d.as_secs()),
                "cw-metal-worker async OCI base-image pre-seeding enabled"
            );
            let backend = Arc::clone(self);
            tokio::spawn(async move {
                backend.oci_preseed_and_refresh_loop().await;
            });
        }
    }

    /// Pre-enqueue startup golden snapshot captures for the default workspace
    /// image. On file-backed nodes, always pin [`UNIVERSAL_WARM_POOL_BASE_SHAPE`]
    /// first so non-warm creates of any universal-eligible shape hit a ready
    /// golden snapshot even when `warm_pool` is unset or holder mode keeps raw
    /// warm-pool shapes.
    fn enqueue_startup_golden_snapshots(&self, golden: &GoldenSnapshotState) {
        if self.dm_thin.is_none()
            && let Ok(key) = compute_golden_snapshot_key_for_image(
                &self.config,
                UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus,
                UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
                UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib,
                None,
            )
        {
            golden.enqueue_capture_with_pin(UNIVERSAL_WARM_POOL_BASE_SHAPE, key, None, false, true);
        }
        if let Some(pool) = &self.warm_pool {
            for target in &pool.targets {
                if let Ok(key) = compute_golden_snapshot_key_for_image(
                    &self.config,
                    target.shape.vcpus,
                    target.shape.memory_mib,
                    target.shape.disk_gib,
                    None,
                ) {
                    golden.enqueue_capture_with_pin(target.shape, key, None, false, true);
                }
            }
        }
    }

    async fn config_for_supervisor(&self) -> MetalHostedGuestConfig {
        let mut config = self.config.clone();
        config.pre_admitted_runtime = self
            .pre_admitted_runtime
            .get_or_init(|| async {
                let started = Instant::now();
                match pre_admit_metal_hosted_runtime_with_pvh_cache(
                    &self.config.runtime_root,
                    &self.config.cw_binary,
                    Some(&self.state_root.join("pvh-kernel")),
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
        // Never expose the shared `<state_root>/volumes` directory in per-VM
        // Landlock rules. Eligible warm standbys and golden restores set
        // `hotplug_volumes_dir` explicitly to their private per-VM
        // `<engine_root>/volumes` directory (#9197).
        config.hotplug_volumes_dir = None;
        config
    }

    /// Build a [`MetalHostedGuestConfig`] for workload supervisors spawned via
    /// [`Self::spawn_workload_supervisor`].
    ///
    /// When `cw-metal-holder` is active, workload supervisors execute in the
    /// separate `cw-metal-vmm-holder` Pod, whose `/opt/codewire/runtime`
    /// `emptyDir` has distinct `(device, inode)` `FileIdentity` and
    /// `(ctime, mtime)` values from `cw-metal-worker`'s Pod. Forwarding
    /// `cw-metal-worker`'s pod-local `pre_admitted_runtime` across that Pod
    /// boundary causes `revalidate_attachment` (`DiskChanged`) and
    /// `AdmittedArtifacts::revalidate` (`IdentityChanged`) to reject every
    /// workload boot and golden restore. Leaving `pre_admitted_runtime` unset
    /// lets each holder-spawned supervisor admit `/opt/codewire/runtime`
    /// directly in its own mount namespace against `cw-runtime.lock.json` and
    /// `artifacts.lock`.
    async fn config_for_workload_supervisor(&self) -> MetalHostedGuestConfig {
        if self.holder.is_some() && self.runtime_cache_state.is_none() {
            // Warm `<state_root>/pvh-kernel` once via `config_for_supervisor`
            // so holder-spawned supervisors can read the shared PVH ELF64
            // cache (~115ms saved per cold boot & standby preboot), while
            // still stripping pod-local `pre_admitted_runtime` whose
            // `(dev, ino)` FileIdentity differs across the Pod boundary.
            let _ = self.config_for_supervisor().await;
            let mut config = self.config.clone();
            config.pre_admitted_runtime = None;
            config.hotplug_volumes_dir = None;
            return config;
        }
        self.config_for_supervisor().await
    }

    async fn supports_inline_binding_async_access(&self) -> bool {
        let caps = self
            .guest_capabilities
            .get_or_init(|| async {
                let caps = probe_hosted_guest_capabilities(&self.config.cw_binary).await;
                if caps.inline_bind_async_access {
                    tracing::info!(
                        cw_binary = %self.config.cw_binary.display(),
                        "staged pod-runtime cw binary advertises inline_bind_async_access capability"
                    );
                } else {
                    tracing::warn!(
                        cw_binary = %self.config.cw_binary.display(),
                        "staged pod-runtime cw binary does not advertise inline_bind_async_access capability; disabling inline workspace binding (falling back to BindWorkspace RPC)"
                    );
                }
                caps
            })
            .await;
        caps.inline_bind_async_access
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
            let Some((shape, key, custom, nested_kvm)) = next else {
                golden.capture_notify.notified().await;
                continue;
            };
            if !golden.has_ready(&key) {
                match self
                    .capture_golden_snapshot(shape, &key, custom.as_ref(), nested_kvm)
                    .await
                {
                    Ok(()) => {
                        let (evicted, keep) = golden.evict_and_keep_set();
                        if let Some(pool) = &self.dm_thin {
                            for evicted_key in &evicted {
                                if let Err(err) = pool.remove_golden_volume(evicted_key) {
                                    tracing::warn!(
                                        key = %&evicted_key[..12.min(evicted_key.len())],
                                        error = %err,
                                        "remove evicted golden dm-thin LV failed"
                                    );
                                }
                            }
                        }
                        match prune_stale_golden_snapshots(&golden.golden_root, &keep) {
                            Ok(pruned) if pruned > 0 => {
                                tracing::info!(pruned, "pruned stale golden snapshot entries");
                            }
                            Ok(_) => {}
                            Err(err) => {
                                tracing::warn!(error = %err, "prune stale golden snapshots failed");
                            }
                        }
                        if let Some(pool) = &self.warm_pool {
                            pool.refill_notify.notify_one();
                        }
                    }
                    Err(err) => {
                        golden
                            .lru
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&key);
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
        custom: Option<&CachedOciImage>,
        nested_kvm: bool,
    ) -> Result<(), WorkerError> {
        self.check_nvme_pressure("golden_capture").await;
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
        // 0700: published golden snapshots are readable only by root; helper
        // captures stage under a separate 0711 `golden-staging` directory.
        fs::set_permissions(&golden.golden_root, fs::Permissions::from_mode(0o700)).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "chmod golden root {}: {err}",
                    golden.golden_root.display()
                ))
            },
        )?;
        fs::create_dir_all(&golden.staging_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden staging root {}: {err}",
                golden.staging_root.display()
            ))
        })?;
        fs::set_permissions(&golden.staging_root, fs::Permissions::from_mode(0o711)).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "chmod golden staging root {}: {err}",
                    golden.staging_root.display()
                ))
            },
        )?;

        let golden_dir_token = uuid::Uuid::new_v4().simple().to_string();
        let engine_root = self
            .state_root
            .join("r")
            .join(format!("g{}", &golden_dir_token[..12]));
        let dm_thin_capture = if let Some(pool) = &self.dm_thin {
            self.prepare_engine_root_dir(&engine_root, uid, gid)?;
            let unified_disk_gib = crate::dm_thin::unified_vm_disk_gib(shape.disk_gib);
            let vol = pool.ensure_golden_capture_volume(seq, unified_disk_gib, uid, gid)?;
            Some(vol)
        } else {
            self.prepare_engine_root(&engine_root, uid, gid, shape.disk_gib)?;
            None
        };
        let capture_lv_name = dm_thin_capture.as_ref().map(|v| v.lv_name.clone());
        let custom_image = match custom {
            Some(cached) => {
                let _oci_lease = self.oci_image_cache.acquire_lease_for_cached(cached);
                let (staged_dir, staged_erofs_layers) =
                    match stage_cached_oci_image_into_engine_root(cached, &engine_root, uid, gid) {
                        Ok(staged) => staged,
                        Err(err) => {
                            if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name) {
                                let _ = pool.remove_lv(lv);
                            }
                            let _ = fs::remove_dir_all(&engine_root);
                            return Err(err);
                        }
                    };
                Some(MetalCustomOciImage {
                    image_ref: cached.image_ref.clone(),
                    image_disk_dir: staged_dir,
                    erofs_layer_disks: staged_erofs_layers,
                })
            }
            None => None,
        };
        let tmp_out = golden
            .staging_root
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
        crate::fs_guard::chown_no_follow_if_root(&tmp_out, uid, gid).map_err(|err| {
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
                custom_image,
                standby_claim_uid: Some(uuid::Uuid::new_v4().to_string()),
                workspace_block_device: dm_thin_capture.as_ref().map(|v| v.device_path.clone()),
                nested_kvm,
                extra_volumes: Vec::new(),
            },
            output_dir: tmp_out.clone(),
            key: key.to_owned(),
        })
        .map_err(|err| WorkerError::Vmm(format!("encode capture_golden command: {err}")))?;
        req_line.push('\n');

        let mut child = match self.spawn_unprivileged_supervisor(uid, gid, None) {
            Ok(child) => child,
            Err(err) => {
                if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name) {
                    let _ = pool.remove_lv(lv);
                }
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(err);
            }
        };
        let helper_cgroup = child.id().and_then(|pid| {
            crate::fs_guard::helper_cgroup_root().and_then(|root| {
                let cg = crate::fs_guard::EphemeralHelperCgroup::try_create_and_attach(
                    &root,
                    &format!("helper-golden-{seq}"),
                    pid,
                )?;
                if let Some(launcher_pid) = child.vmm_launcher_pid() {
                    cg.attach_pid(launcher_pid);
                }
                Some(cg)
            })
        });
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
                stop_supervisor_child(child).await;
                if let Some(cg) = helper_cgroup {
                    cg.kill_and_drain(Duration::from_secs(2));
                }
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
                if let Some(cg) = helper_cgroup {
                    cg.kill_and_drain(Duration::from_secs(2));
                }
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
                    if let Some(cg) = helper_cgroup {
                        cg.kill_and_drain(Duration::from_secs(2));
                    }
                    let _ = fs::remove_dir_all(&engine_root);
                    let _ = fs::remove_dir_all(&tmp_out);
                    return Err(WorkerError::Vmm(format!(
                        "decode capture_golden reply: {err}"
                    )));
                }
            },
            Err(err) => {
                stop_supervisor_child(child).await;
                if let Some(cg) = helper_cgroup {
                    cg.kill_and_drain(Duration::from_secs(2));
                }
                let _ = fs::remove_dir_all(&engine_root);
                let _ = fs::remove_dir_all(&tmp_out);
                return Err(WorkerError::Vmm(format!(
                    "read capture_golden reply: {err}"
                )));
            }
        };
        let _ = child.wait().await;
        if let Some(cg) = helper_cgroup {
            cg.kill_and_drain(Duration::from_secs(2));
        }
        let _ = fs::remove_dir_all(&engine_root);

        match reply {
            HostedSupervisorReply::Captured { key: captured_key } if captured_key == key => {
                let sealed_handle =
                    match seal_golden_snapshot_dir_for_publish(&tmp_out, Some((0, 0))) {
                        Ok(handle) => handle,
                        Err(err) => {
                            if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name) {
                                let _ = pool.remove_lv(lv);
                            }
                            let _ =
                                fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o700));
                            let _ = fs::remove_dir_all(&tmp_out);
                            return Err(err);
                        }
                    };
                if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name)
                    && let Err(err) = pool.publish_golden_volume(lv, key)
                {
                    let _ = pool.remove_lv(lv);
                    let _ = fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o700));
                    let _ = fs::remove_dir_all(&tmp_out);
                    return Err(err);
                }
                let final_dir = golden.snapshot_dir(key);
                if final_dir.exists() {
                    let _ = fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o700));
                    let _ = fs::remove_dir_all(&tmp_out);
                } else {
                    fs::rename(&tmp_out, &final_dir).map_err(|err| {
                        let _ = fs::set_permissions(&tmp_out, fs::Permissions::from_mode(0o700));
                        let _ = fs::remove_dir_all(&tmp_out);
                        WorkerError::Vmm(format!(
                            "publish golden snapshot {}: {err}",
                            final_dir.display()
                        ))
                    })?;
                    golden.sealed_handles.insert(key.to_owned(), sealed_handle);
                    let workspace_image = custom
                        .map(|cached| cached.image_ref.clone())
                        .unwrap_or_else(|| self.config.workspace_image.clone());
                    golden.record_ready_ref(key, workspace_image);
                }
                tracing::info!(
                    ?shape,
                    key = %&key[..12.min(key.len())],
                    dm_thin = self.dm_thin.is_some(),
                    "captured content-addressed pre-handover golden snapshot (0 idle RAM)"
                );
                Ok(())
            }
            HostedSupervisorReply::Error { message } => {
                if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name) {
                    let _ = pool.remove_lv(lv);
                }
                let _ = fs::remove_dir_all(&tmp_out);
                Err(WorkerError::Vmm(format!(
                    "capture golden snapshot: {message}"
                )))
            }
            _ => {
                if let (Some(pool), Some(lv)) = (&self.dm_thin, &capture_lv_name) {
                    let _ = pool.remove_lv(lv);
                }
                let _ = fs::remove_dir_all(&tmp_out);
                Err(WorkerError::Vmm(
                    "unexpected reply from capture_golden supervisor".into(),
                ))
            }
        }
    }

    async fn ensure_cached_oci_image(
        &self,
        raw_ref: &str,
        spec: &VmmLaunchSpec,
        claim_uid: &str,
        egress_token: &str,
    ) -> Result<CachedOciImage, WorkerError> {
        let parsed = RegistryReference::parse_normalized(raw_ref).map_err(|err| {
            WorkerError::InvalidRequest(format!("invalid OCI image reference {raw_ref:?}: {err}"))
        })?;
        let normalized_ref = if parsed.digest().is_some() {
            format!(
                "{}/{}@{}",
                parsed.registry(),
                parsed.repository(),
                parsed.manifest_reference()
            )
        } else {
            format!(
                "{}/{}:{}",
                parsed.registry(),
                parsed.repository(),
                parsed.manifest_reference()
            )
        };
        let key = OciImageCacheState::key_for(&normalized_ref);

        loop {
            if let Some(cached) = self
                .oci_image_cache
                .load_ready_async(&key, &normalized_ref)
                .await
            {
                return Ok(cached);
            }
            let waiter = {
                let mut in_flight = self
                    .oci_image_cache
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(notify) = in_flight.get(&key) {
                    Some(Arc::clone(notify))
                } else {
                    in_flight.insert(key.clone(), Arc::new(Notify::new()));
                    None
                }
            };
            if let Some(notify) = waiter {
                notify.notified().await;
                continue;
            }

            // Ensure `in_flight` is removed and waiters are woken even if this
            // future is cancelled mid-pull (e.g. HTTP client disconnect).
            let _in_flight_guard = InFlightOciPullGuard {
                in_flight: &self.oci_image_cache.in_flight,
                key: key.clone(),
            };
            return self
                .pull_oci_image_into_cache(
                    &key,
                    &normalized_ref,
                    spec.resources.vcpus,
                    spec.resources.memory_mib,
                    claim_uid,
                    egress_token,
                    false,
                    false,
                )
                .await;
        }
    }

    async fn preseed_or_refresh_oci_image(
        &self,
        normalized_ref: &str,
        pod_uid: uuid::Uuid,
        egress_token: &str,
        replace_existing: bool,
    ) -> Result<CachedOciImage, WorkerError> {
        let key = OciImageCacheState::key_for(normalized_ref);
        let claim_uid = pod_uid.to_string();
        loop {
            if !replace_existing
                && let Some(cached) = self
                    .oci_image_cache
                    .load_ready_async(&key, normalized_ref)
                    .await
            {
                return Ok(cached);
            }
            let waiter = {
                let mut in_flight = self
                    .oci_image_cache
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(notify) = in_flight.get(&key) {
                    Some(Arc::clone(notify))
                } else {
                    in_flight.insert(key.clone(), Arc::new(Notify::new()));
                    None
                }
            };
            if let Some(notify) = waiter {
                notify.notified().await;
                if !replace_existing {
                    continue;
                }
                if let Some(cached) = self
                    .oci_image_cache
                    .load_ready_async(&key, normalized_ref)
                    .await
                {
                    return Ok(cached);
                }
                continue;
            }
            let _in_flight_guard = InFlightOciPullGuard {
                in_flight: &self.oci_image_cache.in_flight,
                key: key.clone(),
            };
            let pull_cfg = self.golden_pull_vm.config();
            return self
                .pull_oci_image_into_cache(
                    &key,
                    normalized_ref,
                    pull_cfg.vcpus,
                    pull_cfg.memory_mib,
                    &claim_uid,
                    egress_token,
                    replace_existing,
                    true,
                )
                .await;
        }
    }

    /// Gracefully stop the golden Phase-1 OCI pull VM capturer and clean up
    /// any in-flight capture staging directory while preserving the sealed
    /// golden bundle on disk for post-restart rehydration.
    pub async fn shutdown_warm_pull_vm(&self) {
        self.golden_pull_vm
            .shutdown_and_drain(SUPERVISOR_STOP_TIMEOUT)
            .await;
    }

    async fn golden_pull_vm_capture_loop(self: Arc<Self>) {
        let pull_cfg = self.golden_pull_vm.config();
        let Ok(key) = compute_golden_pull_vm_key(&self.config, pull_cfg.vcpus, pull_cfg.memory_mib)
        else {
            tracing::warn!("unable to compute golden Phase-1 OCI pull VM key; disabling capture");
            return;
        };
        if self.golden_pull_vm.rehydrate_for_key(&key) {
            tracing::info!(
                key = %&key[..12.min(key.len())],
                vcpus = pull_cfg.vcpus,
                memory_mib = pull_cfg.memory_mib,
                "rehydrated sealed golden Phase-1 OCI pull VM snapshot from disk (0 idle RAM)"
            );
        }
        while !self.golden_pull_vm.is_shutting_down() {
            if !self.golden_pull_vm.has_ready_for(&key) {
                match self.capture_golden_pull_vm_snapshot(&key).await {
                    Ok(()) => {
                        tracing::info!(
                            key = %&key[..12.min(key.len())],
                            vcpus = pull_cfg.vcpus,
                            memory_mib = pull_cfg.memory_mib,
                            "captured sealed golden Phase-1 OCI pull VM snapshot (0 idle RAM)"
                        );
                    }
                    Err(err) => {
                        if self.golden_pull_vm.is_shutting_down() {
                            break;
                        }
                        tracing::warn!(
                            error = %err,
                            retry_secs = WARM_PULL_VM_RETRY_BACKOFF.as_secs(),
                            "golden Phase-1 OCI pull VM capture failed; will retry"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(WARM_PULL_VM_RETRY_BACKOFF) => {}
                            _ = self.golden_pull_vm.wait_for_capture_signal() => {}
                        }
                        continue;
                    }
                }
            }
            if self.golden_pull_vm.is_shutting_down() {
                break;
            }
            self.golden_pull_vm.wait_for_capture_signal().await;
        }
    }

    async fn capture_golden_pull_vm_snapshot(&self, key: &str) -> Result<(), WorkerError> {
        let pull_cfg = self.golden_pull_vm.config();
        self.golden_pull_vm.prepare_capture_dirs()?;

        let seq = self
            .oci_image_cache
            .next_seq
            .fetch_add(1, Ordering::Relaxed);
        let pull_dir_token = uuid::Uuid::new_v4().simple().to_string();
        let engine_root = self
            .state_root
            .join("r")
            .join(format!("pg{}", &pull_dir_token[..12]));
        let uid = self
            .oci_image_cache
            .uid_base
            .saturating_add(u32::try_from(seq % 10_000).unwrap_or(0));
        let gid = uid;
        self.prepare_engine_root_dir(&engine_root, uid, gid)?;

        let staged_dir = self
            .golden_pull_vm
            .staging_dir()
            .join(format!(".tmp-{}-{seq}", &key[..12.min(key.len())]));
        let _ = fs::remove_dir_all(&staged_dir);
        fs::create_dir_all(&staged_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden pull VM staged dir {}: {err}",
                staged_dir.display()
            ))
        })?;
        fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| WorkerError::Vmm(format!("chmod {}: {err}", staged_dir.display())))?;
        crate::fs_guard::chown_no_follow_if_root(&staged_dir, uid, gid)
            .map_err(|err| WorkerError::Vmm(format!("fchown {}: {err}", staged_dir.display())))?;

        let mut cleanup = OciPullCleanupGuard {
            engine_root: Some(engine_root.clone()),
            tmp_dir: Some(staged_dir.clone()),
            helper_cgroup: None,
        };

        let mut req_line =
            serde_json::to_string(&HostedSupervisorCommand::CaptureGoldenPullOciImage {
                config: self.config_for_supervisor().await,
                spec: MetalWarmOciPullSpec {
                    engine_root: engine_root.clone(),
                    vcpus: pull_cfg.vcpus,
                    memory_mib: pull_cfg.memory_mib,
                },
                output_dir: staged_dir.clone(),
                key: key.to_owned(),
            })
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "encode capture_golden_pull_oci_image command: {err}"
                ))
            })?;
        req_line.push('\n');

        let child = self.spawn_unprivileged_supervisor(uid, gid, None)?;
        cleanup.helper_cgroup = child.id().and_then(|pid| {
            crate::fs_guard::helper_cgroup_root().and_then(|root| {
                let cg = crate::fs_guard::EphemeralHelperCgroup::try_create_and_attach(
                    &root,
                    &format!("helper-oci-golden-{seq}"),
                    pid,
                )?;
                if let Some(launcher_pid) = child.vmm_launcher_pid() {
                    cg.attach_pid(launcher_pid);
                }
                Some(cg)
            })
        });

        let line = exchange_pull_supervisor_command(
            child,
            None,
            &req_line,
            false,
            SUPERVISOR_STOP_TIMEOUT,
        )
        .await
        .map_err(|err| match err {
            PullExchangeError::Fatal(e) => e,
            PullExchangeError::StandbyUnhealthy(msg) => WorkerError::Vmm(msg),
        })?;
        if let Some(cg) = cleanup.helper_cgroup.take() {
            cg.kill_and_drain(Duration::from_secs(2));
        }
        if let Some(dir) = cleanup.engine_root.take() {
            // Engine root is ephemeral for capture and safe to remove once supervisor exits.
            let _ = fs::remove_dir_all(&dir);
        }

        let reply: HostedSupervisorReply = serde_json::from_str(line.trim()).map_err(|err| {
            WorkerError::Vmm(format!("decode capture_golden_pull_oci_image reply: {err}"))
        })?;
        match reply {
            HostedSupervisorReply::Captured { .. } => {
                let handle = seal_golden_pull_bundle_for_publish(&staged_dir, Some((0, 0)))?;
                let final_dir = self.golden_pull_vm.dir_for_key(key);
                swap_oci_cache_dir(
                    self.golden_pull_vm.staging_dir(),
                    &staged_dir,
                    &final_dir,
                    key,
                    seq,
                )?;
                cleanup.tmp_dir = None;
                self.golden_pull_vm
                    .install_sealed(key.to_owned(), final_dir, handle);
                Ok(())
            }
            HostedSupervisorReply::Error { message } => Err(WorkerError::Vmm(format!(
                "capture_golden_pull_oci_image failed: {message}"
            ))),
            _ => Err(WorkerError::Vmm(
                "unexpected reply from capture_golden_pull_oci_image supervisor".into(),
            )),
        }
    }

    async fn oci_preseed_and_refresh_loop(self: Arc<Self>) {
        let http_client = reqwest::Client::new();
        let mirror_addr = resolve_metal_oci_mirror_addr(&self.config).ok().flatten();

        // Initial async boot pre-seed pass: pull any missing top base images
        // via disposable Phase-1 KVM VMs and record baseline Zot digests.
        self.run_oci_preseed_pass(&http_client, mirror_addr, false)
            .await;

        let Some(interval) = self.oci_preseed.config.refresh_interval else {
            return;
        };
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // Consume immediate first tick already covered by boot pass.
        loop {
            ticker.tick().await;
            self.run_oci_preseed_pass(&http_client, mirror_addr, true)
                .await;
        }
    }

    async fn run_oci_preseed_pass(
        &self,
        http_client: &reqwest::Client,
        mirror_addr: Option<SocketAddrV4>,
        check_digest_refresh: bool,
    ) {
        let creds = self.oci_preseed.config.resolve_credentials();
        if creds.is_none() {
            if check_digest_refresh {
                tracing::debug!(
                    pod_uid_configured = self.oci_preseed.config.pod_uid.is_some(),
                    token_path = %self.oci_preseed.config.egress_token_path.display(),
                    "skipping OCI pre-seed refresh: pre-seed pod_uid or egress token not configured on this node"
                );
            } else {
                tracing::warn!(
                    pod_uid_configured = self.oci_preseed.config.pod_uid.is_some(),
                    token_path = %self.oci_preseed.config.egress_token_path.display(),
                    "skipping startup OCI base-image pre-seed: pre-seed pod_uid or egress token not configured on this node"
                );
            }
            return;
        }
        let Some((pod_uid, egress_token)) = creds else {
            return;
        };

        let images = self.oci_preseed.config.images.clone();
        let concurrency = self.oci_preseed.config.concurrency;
        run_bounded_parallel(images, concurrency, |normalized_ref| {
            let egress_token = egress_token.clone();
            async move {
                self.preseed_single_oci_image(
                    &normalized_ref,
                    http_client,
                    mirror_addr,
                    check_digest_refresh,
                    pod_uid,
                    &egress_token,
                )
                .await;
            }
        })
        .await;
    }

    async fn preseed_single_oci_image(
        &self,
        normalized_ref: &str,
        http_client: &reqwest::Client,
        mirror_addr: Option<SocketAddrV4>,
        check_digest_refresh: bool,
        pod_uid: uuid::Uuid,
        egress_token: &str,
    ) {
        let key = OciImageCacheState::key_for(normalized_ref);
        let is_cached = self
            .oci_image_cache
            .load_ready_async(&key, normalized_ref)
            .await
            .is_some();

        let latest_digest = match mirror_addr {
            Some(addr) => head_zot_manifest_digest(http_client, addr, normalized_ref).await,
            None => None,
        };

        let needs_refresh = if !is_cached {
            false
        } else if check_digest_refresh {
            match (&latest_digest, self.oci_preseed.last_digest(normalized_ref)) {
                (Some(latest), Some(prev)) if latest != &prev => {
                    tracing::info!(
                        image = %normalized_ref,
                        old_digest = %prev,
                        new_digest = %latest,
                        "Zot mirror tag digest changed; refreshing cached OCI image via Phase-1 KVM VM"
                    );
                    true
                }
                (Some(latest), None) => {
                    self.oci_preseed
                        .record_digest(normalized_ref, latest.clone());
                    false
                }
                _ => false,
            }
        } else {
            if let Some(latest) = &latest_digest {
                self.oci_preseed
                    .record_digest(normalized_ref, latest.clone());
            }
            false
        };

        if is_cached && !needs_refresh {
            if !check_digest_refresh
                && let Some(cached) = self
                    .oci_image_cache
                    .load_ready_async(&key, normalized_ref)
                    .await
            {
                let warmup = self.enqueue_preseeded_golden_and_warm_target(&cached);
                if warmup.any_activity() {
                    tracing::info!(
                        image = %cached.image_ref,
                        build_id = %cached.build_id,
                        golden_enqueued = warmup.golden_enqueued,
                        warm_targets_registered = warmup.warm_targets_registered,
                        warm_targets_deferred_admission = warmup.warm_targets_deferred_admission,
                        warm_targets_skipped_lru_full = warmup.warm_targets_skipped_lru_full,
                        "warmed pre-existing cached OCI base image on boot"
                    );
                }
            }
            return;
        }

        let started = Instant::now();
        match self
            .preseed_or_refresh_oci_image(normalized_ref, pod_uid, egress_token, needs_refresh)
            .await
        {
            Ok(cached) => {
                if let Some(latest) = latest_digest {
                    self.oci_preseed.record_digest(normalized_ref, latest);
                }
                let warmup = self.enqueue_preseeded_golden_and_warm_target(&cached);
                tracing::info!(
                    image = %cached.image_ref,
                    build_id = %cached.build_id,
                    refreshed = needs_refresh,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    golden_enqueued = warmup.golden_enqueued,
                    warm_targets_registered = warmup.warm_targets_registered,
                    warm_targets_deferred_admission = warmup.warm_targets_deferred_admission,
                    warm_targets_skipped_lru_full = warmup.warm_targets_skipped_lru_full,
                    "pre-seeded OCI base image via disposable Phase-1 KVM VM"
                );
            }
            Err(err) => {
                tracing::warn!(
                    image = %normalized_ref,
                    refreshed = needs_refresh,
                    error = %err,
                    "async OCI base-image pre-seed failed; will retry on next refresh cycle"
                );
            }
        }
    }

    /// Enqueue automatic golden snapshot capture (0 idle RAM once captured) and
    /// register admission-gated warm-pool standby targets for a pre-seeded OCI
    /// base image (#8109). Respects `oci_lru_max` (never evicting active user
    /// OCI targets) and `WorkerMemoryBudget::can_admit_warm_standby` (graceful
    /// admission backoff under host memory pressure/cap).
    fn enqueue_preseeded_golden_and_warm_target(
        &self,
        cached: &CachedOciImage,
    ) -> PreseedWarmupOutcome {
        let mut outcome = PreseedWarmupOutcome::default();
        if !self
            .oci_preseed
            .config
            .should_golden_preseed(&cached.image_ref)
        {
            return outcome;
        }
        let warm_targets = self
            .warm_pool
            .as_ref()
            .map(|pool| pool.targets.as_slice())
            .unwrap_or(&[]);
        let shapes = self.oci_preseed.config.resolve_golden_shapes(warm_targets);
        let nested_variants = self.oci_preseed.config.nested_kvm_variants();
        let mut projected_extra_warm_mib = 0_u32;

        for &shape in &shapes {
            for &nested_kvm in nested_variants {
                if let Some(golden) = &self.golden_snapshots
                    && let Ok(key) = compute_golden_snapshot_key_for_image_with_nested_kvm(
                        &self.config,
                        shape.vcpus,
                        shape.memory_mib,
                        shape.disk_gib,
                        Some((cached.image_ref.as_str(), cached.build_id.as_str())),
                        nested_kvm,
                    )
                    && golden.enqueue_capture(shape, key, Some(cached.clone()), nested_kvm)
                {
                    outcome.golden_enqueued += 1;
                }

                let Some(pool) = &self.warm_pool else {
                    continue;
                };
                if pool.oci_lru_max == 0 {
                    continue;
                }
                let admission = {
                    // Lock ordering invariant: `oci_targets` before `ready` before `memory_budget`.
                    let oci_targets = pool
                        .oci_targets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let already_present = oci_targets
                        .iter()
                        .any(|t| t.matches(shape, Some(cached.build_id.as_str()), nested_kvm));
                    if !already_present && oci_targets.len() >= pool.oci_lru_max {
                        Err(PreseedWarmSkip::LruFull)
                    } else {
                        let ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                        let budget = self
                            .memory_budget
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        match budget {
                            Some(b) => {
                                let ready_mib = self
                                    .ready_warm_pool_memory_mib(&ready, pool.cow_working_set_mib);
                                let warm_mib = ready_mib
                                    .saturating_add(
                                        pool.in_flight_memory_mib.load(Ordering::Acquire),
                                    )
                                    .saturating_add(projected_extra_warm_mib);
                                if b.can_admit_warm_standby(
                                    shape.memory_mib,
                                    warm_mib,
                                    pool.memory_cap,
                                ) {
                                    let slot_mib = if already_present {
                                        0
                                    } else {
                                        b.idle_standby_footprint_mib(shape.memory_mib)
                                    };
                                    Ok(slot_mib)
                                } else {
                                    Err(PreseedWarmSkip::AdmissionBackoff)
                                }
                            }
                            None => Ok(0),
                        }
                    }
                };
                match admission {
                    Ok(slot_mib) => {
                        self.record_dynamic_warm_target(shape, Some(cached), nested_kvm);
                        projected_extra_warm_mib =
                            projected_extra_warm_mib.saturating_add(slot_mib);
                        outcome.warm_targets_registered += 1;
                    }
                    Err(PreseedWarmSkip::LruFull) => {
                        outcome.warm_targets_skipped_lru_full += 1;
                    }
                    Err(PreseedWarmSkip::AdmissionBackoff) => {
                        tracing::debug!(
                            image = %cached.image_ref,
                            ?shape,
                            nested_kvm,
                            "deferring pre-seed OCI warm-pool target registration under memory admission guardrail"
                        );
                        outcome.warm_targets_deferred_admission += 1;
                    }
                }
            }
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn pull_oci_image_into_cache(
        &self,
        key: &str,
        normalized_ref: &str,
        vcpus: u32,
        memory_mib: u32,
        claim_uid: &str,
        egress_token: &str,
        replace_existing: bool,
        allow_shared_erofs_promotion: bool,
    ) -> Result<CachedOciImage, WorkerError> {
        let pod_uid: uuid::Uuid = claim_uid.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "claim_uid {claim_uid:?} is not a valid UUID for OCI pull: {err}"
            ))
        })?;
        self.check_nvme_pressure("oci_pull").await;
        fs::create_dir_all(&self.oci_image_cache.cache_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create OCI image cache root {}: {err}",
                self.oci_image_cache.cache_root.display()
            ))
        })?;
        // 0700 root-owned: no unprivileged tenant or pull UID can traverse or
        // modify published shared OCI image cache entries.
        fs::set_permissions(
            &self.oci_image_cache.cache_root,
            fs::Permissions::from_mode(0o700),
        )
        .map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod OCI image cache root {}: {err}",
                self.oci_image_cache.cache_root.display()
            ))
        })?;
        fs::create_dir_all(&self.oci_image_cache.staging_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create OCI image staging root {}: {err}",
                self.oci_image_cache.staging_root.display()
            ))
        })?;
        // 0711 root-owned: traversable by the dedicated non-tenant pull UID
        // for its own staging subdir without listing or touching sibling dirs.
        fs::set_permissions(
            &self.oci_image_cache.staging_root,
            fs::Permissions::from_mode(0o711),
        )
        .map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod OCI image staging root {}: {err}",
                self.oci_image_cache.staging_root.display()
            ))
        })?;

        let erofs_requested = parse_erofs_layers_enabled(
            std::env::var(CW_METAL_EROFS_LAYERS_ENABLED_ENV)
                .ok()
                .as_deref(),
        );
        let erofs_cache = Arc::clone(&self.oci_image_cache.erofs_cache);
        let erofs_cache_dir = erofs_cache.cache_dir().to_path_buf();
        // Resolve exact EROFS layer keys from the local Zot mirror (and peer
        // workers when configured) and wait on bounded singleflight BEFORE
        // acquiring the global Phase-1 Pull VM concurrency permit so waiters
        // and slow metadata/peer calls never head-of-line block unrelated pulls.
        let (planned_erofs_keys, _layer_singleflight_guard) = if erofs_requested {
            let mut singleflight_keys = Vec::new();
            let mut planned_keys = match resolve_metal_oci_mirror_addr(&self.config).ok().flatten()
            {
                Some(mirror_addr) => {
                    match resolve_zot_erofs_layer_plan(
                        &self.oci_image_cache.zot_http_client,
                        mirror_addr,
                        normalized_ref,
                    )
                    .await
                    {
                        ZotErofsLayerPlan::ExactDiffIdKeys(keys) => keys,
                        ZotErofsLayerPlan::CompressedLayerFallback(keys) => {
                            singleflight_keys = keys;
                            Vec::new()
                        }
                        ZotErofsLayerPlan::Unavailable => Vec::new(),
                    }
                }
                None => Vec::new(),
            };
            let peer_fetcher = self.oci_image_cache.peer_erofs_fetcher();
            let mut expected_layer_sha256s = std::collections::BTreeMap::new();
            if peer_fetcher.is_enabled()
                && let Some(peer_rec) = peer_fetcher
                    .fetch_record_from_peers(key, normalized_ref)
                    .await
            {
                for layer_key in peer_rec.record.erofs_layers {
                    if !planned_keys.contains(&layer_key) {
                        planned_keys.push(layer_key);
                    }
                }
                expected_layer_sha256s = peer_rec.layer_sha256s;
            }
            let sf_targets = if !planned_keys.is_empty() {
                &planned_keys
            } else {
                &singleflight_keys
            };
            let guard = if !sf_targets.is_empty() {
                let guard = erofs_cache
                    .acquire_singleflight_bounded(
                        sf_targets,
                        DEFAULT_EROFS_SINGLEFLIGHT_WAIT_TIMEOUT,
                    )
                    .await;
                if guard.timed_out() {
                    tracing::debug!(
                        image = %normalized_ref,
                        layers = sf_targets.len(),
                        "EROFS layer singleflight wait reached bounded timeout; proceeding independently"
                    );
                }
                if peer_fetcher.is_enabled() && !planned_keys.is_empty() {
                    let summary = peer_fetcher
                        .prewarm_layers_from_peers(
                            &planned_keys,
                            &expected_layer_sha256s,
                            &erofs_cache_dir,
                            Some((0, 0)),
                        )
                        .await;
                    if summary.fetched > 0 {
                        tracing::info!(
                            image = %normalized_ref,
                            fetched = summary.fetched,
                            already_cached = summary.already_cached,
                            missed = summary.missed,
                            bytes_fetched = summary.bytes_fetched,
                            "pre-warmed verified EROFS layers from peer workers"
                        );
                    }
                }
                Some(guard)
            } else {
                None
            };
            (planned_keys, guard)
        } else {
            (Vec::new(), None)
        };
        let erofs_promotion_policy = select_erofs_promotion_policy(
            erofs_requested,
            allow_shared_erofs_promotion,
            normalized_ref,
            &planned_erofs_keys,
        );
        let erofs_enabled = !matches!(erofs_promotion_policy, ErofsPromotionPolicy::DenyUntrusted);
        // Pin all planned EROFS keys (both cache hits and misses) across
        // filtering, Phase-1 Pull VM execution, and image publication so
        // concurrent `record_and_evict` can never unlink an advertised layer.
        let _erofs_pin_guard = if erofs_enabled && !planned_erofs_keys.is_empty() {
            Some(erofs_cache.pin_layers(&planned_erofs_keys))
        } else {
            None
        };
        let erofs_cached_layers = if erofs_enabled && !planned_erofs_keys.is_empty() {
            let erofs_cache_for_filter = Arc::clone(&erofs_cache);
            let planned_for_filter = planned_erofs_keys.clone();
            tokio::task::spawn_blocking(move || {
                erofs_cache_for_filter.filter_cached_layers(&planned_for_filter)
            })
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!("filter cached EROFS layers task failed: {err}"))
            })?
        } else {
            Vec::new()
        };

        // Bound concurrent Phase-1 Pull VMs (both MAP_PRIVATE golden forks and
        // cold fallbacks) strictly around VM execution so singleflight waiters
        // never consume pull permits.
        let _pull_permit = self.golden_pull_vm.acquire_pull_permit().await?;
        let pull_cfg = self.golden_pull_vm.config();
        let golden_pull_key = if self.golden_pull_vm.is_enabled() {
            compute_golden_pull_vm_key(&self.config, pull_cfg.vcpus, pull_cfg.memory_mib).ok()
        } else {
            None
        };
        let mut golden_pull_bundle = golden_pull_key
            .as_deref()
            .and_then(|k| self.golden_pull_vm.get_verified(k));

        let (reply, target_dir, seq, _cleanup) = loop {
            let golden_attempt = golden_pull_bundle.take();
            let is_golden = golden_attempt.is_some();
            let seq = self
                .oci_image_cache
                .next_seq
                .fetch_add(1, Ordering::Relaxed);
            let pull_dir_token = uuid::Uuid::new_v4().simple().to_string();
            let engine_root = self
                .state_root
                .join("r")
                .join(format!("p{}", &pull_dir_token[..12]));
            // Dedicated non-tenant pull UID (disjoint from VM uid_slots) so no
            // tenant VM ever shares a UID with the Phase 1 OCI pull supervisor.
            let uid = self
                .oci_image_cache
                .uid_base
                .saturating_add(u32::try_from(seq % 10_000).unwrap_or(0));
            let gid = uid;
            self.prepare_engine_root_dir(&engine_root, uid, gid)?;
            let mut cleanup = OciPullCleanupGuard {
                engine_root: Some(engine_root.clone()),
                tmp_dir: None,
                helper_cgroup: None,
            };

            let staged_golden = if let Some((golden_dir, handle)) = golden_attempt {
                let dst = engine_root.join("golden-in");
                match stage_golden_pull_bundle_for_vm(&golden_dir, &dst, uid, gid) {
                    Ok(()) => Some((dst, handle)),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "failed to stage golden Phase-1 OCI pull bundle; falling back to cold pull"
                        );
                        if let Some(k) = golden_pull_key.as_deref() {
                            self.golden_pull_vm.invalidate(k);
                        }
                        drop(cleanup);
                        continue;
                    }
                }
            } else {
                None
            };

            let child = self.spawn_unprivileged_supervisor(uid, gid, None)?;
            cleanup.helper_cgroup = child.id().and_then(|pid| {
                crate::fs_guard::helper_cgroup_root().and_then(|root| {
                    let cg = crate::fs_guard::EphemeralHelperCgroup::try_create_and_attach(
                        &root,
                        &format!("helper-oci-{seq}"),
                        pid,
                    )?;
                    if let Some(launcher_pid) = child.vmm_launcher_pid() {
                        cg.attach_pid(launcher_pid);
                    }
                    Some(cg)
                })
            });

            let staging_parent = self
                .oci_image_cache
                .staging_root
                .join(format!(".tmp-{}-{seq}", &key[..12.min(key.len())]));
            let _ = fs::remove_dir_all(&staging_parent);
            fs::create_dir_all(&staging_parent).map_err(|err| {
                WorkerError::Vmm(format!(
                    "create OCI pull staging dir {}: {err}",
                    staging_parent.display()
                ))
            })?;
            cleanup.tmp_dir = Some(staging_parent.clone());
            fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700)).map_err(
                |err| WorkerError::Vmm(format!("chmod {}: {err}", staging_parent.display())),
            )?;
            crate::fs_guard::chown_no_follow_if_root(&staging_parent, uid, gid).map_err(|err| {
                WorkerError::Vmm(format!("fchown {}: {err}", staging_parent.display()))
            })?;
            // `run_oci_pull_vm` calls `set_permissions(parent, 0o700)` and creates
            // a sibling `.staging-custom-*` dir inside `target_directory.parent()`,
            // so `target_directory` must sit one level below the pull-UID-owned
            // `staging_parent` (never directly under root-owned `staging_root`).
            let target_dir = staging_parent.join("out");

            let pull_spec = MetalOciPullSpec {
                engine_root: engine_root.clone(),
                image_reference: normalized_ref.to_owned(),
                pod_uid,
                egress_token: egress_token.to_owned(),
                vcpus: vcpus.max(pull_cfg.vcpus),
                memory_mib: memory_mib.max(pull_cfg.memory_mib),
                target_directory: target_dir.clone(),
                erofs_enabled,
                erofs_cached_layers: erofs_cached_layers.clone(),
                erofs_allowed_upload_keys: Some(if erofs_enabled {
                    planned_erofs_keys.clone()
                } else {
                    Vec::new()
                }),
            };
            let mut req_line = if let Some((staged_golden_dir, handle)) = staged_golden {
                serde_json::to_string(&HostedSupervisorCommand::PullOciImageFromGolden {
                    config: self.config_for_supervisor().await,
                    spec: pull_spec,
                    manifest: Box::new(handle.manifest().clone()),
                    staged_golden_dir,
                })
                .map_err(|err| {
                    WorkerError::Vmm(format!("encode pull_oci_image_from_golden command: {err}"))
                })?
            } else {
                serde_json::to_string(&HostedSupervisorCommand::PullOciImage {
                    config: self.config_for_supervisor().await,
                    spec: pull_spec,
                })
                .map_err(|err| WorkerError::Vmm(format!("encode pull_oci_image command: {err}")))?
            };
            req_line.push('\n');

            match exchange_pull_supervisor_command(
                child,
                None,
                &req_line,
                is_golden,
                SUPERVISOR_STOP_TIMEOUT,
            )
            .await
            {
                Ok(line) => {
                    let reply: HostedSupervisorReply =
                        serde_json::from_str(line.trim()).map_err(|err| {
                            WorkerError::Vmm(format!("decode pull_oci_image reply: {err}"))
                        })?;
                    if let Some(cg) = cleanup.helper_cgroup.take() {
                        cg.kill_and_drain(Duration::from_secs(2));
                    }
                    if let Some(dir) = cleanup.engine_root.take() {
                        let _ = fs::remove_dir_all(&dir);
                    }
                    if is_golden
                        && let Some(message) = match &reply {
                            HostedSupervisorReply::GoldenPullFallback { message } => {
                                Some(message.as_str())
                            }
                            HostedSupervisorReply::Error { message }
                                if is_legacy_golden_pull_fallback_message(message) =>
                            {
                                Some(message.as_str())
                            }
                            _ => None,
                        }
                    {
                        tracing::warn!(
                            error = %message,
                            "golden Phase-1 OCI pull fork failed; invalidating snapshot and falling back to cold pull"
                        );
                        if let Some(k) = golden_pull_key.as_deref() {
                            self.golden_pull_vm.invalidate(k);
                        }
                        drop(cleanup);
                        continue;
                    }
                    break (reply, target_dir, seq, cleanup);
                }
                Err(PullExchangeError::StandbyUnhealthy(reason)) => {
                    tracing::warn!(
                        reason = %reason,
                        "golden-forked Phase-1 OCI pull VM unhealthy; falling back to cold pull"
                    );
                    if let Some(k) = golden_pull_key.as_deref() {
                        self.golden_pull_vm.invalidate(k);
                    }
                    drop(cleanup);
                    continue;
                }
                Err(PullExchangeError::Fatal(err)) => return Err(err),
            }
        };

        match reply {
            HostedSupervisorReply::Pulled { .. } => {
                let oci_cache = Arc::clone(&self.oci_image_cache);
                let key_owned = key.to_owned();
                let normalized_ref_owned = normalized_ref.to_owned();
                let published = tokio::task::spawn_blocking(move || {
                    publish_pulled_oci_image_blocking(
                        &oci_cache,
                        &target_dir,
                        &key_owned,
                        &normalized_ref_owned,
                        seq,
                        replace_existing,
                        &erofs_promotion_policy,
                    )
                })
                .await
                .map_err(|err| {
                    WorkerError::Vmm(format!("publish OCI image cache task failed: {err}"))
                })??;
                Ok(published)
            }
            HostedSupervisorReply::Error { message }
            | HostedSupervisorReply::GoldenPullFallback { message } => Err(WorkerError::Vmm(
                format!("pull custom OCI image {normalized_ref}: {message}"),
            )),
            _ => Err(WorkerError::Vmm(
                "unexpected reply from pull_oci_image supervisor".into(),
            )),
        }
    }

    /// Select a ready content-addressed golden snapshot for `requested_shape`.
    /// Prefers an already-ready exact-shape match (avoiding post-restore resize
    /// for holder-mode warm-pool shapes and pre-seeded OCI shapes), then falls
    /// back to the canonical universal base shape (`1c/1G/32G` on file-backed
    /// nodes). When neither is ready, enqueues capture for the canonical shape
    /// so subsequent non-warm creates hit golden instead of full cold boot.
    fn resolve_golden_snapshot_for_restore<'a>(
        &self,
        golden: &'a GoldenSnapshotState,
        requested_shape: WarmPoolShape,
        custom: Option<&CachedOciImage>,
        nested_kvm: bool,
    ) -> Option<(WarmPoolShape, String, ActiveKeyLeaseGuard<'a>)> {
        let canonical_shape = canonical_warm_pool_shape(requested_shape, self.dm_thin.is_none());
        let custom_key = custom.map(|c| (c.image_ref.as_str(), c.build_id.as_str()));

        if requested_shape != canonical_shape
            && let Ok(exact_key) = compute_golden_snapshot_key_for_image_with_nested_kvm(
                &self.config,
                requested_shape.vcpus,
                requested_shape.memory_mib,
                requested_shape.disk_gib,
                custom_key,
                nested_kvm,
            )
        {
            let exact_lease = golden.acquire_restore_lease(&exact_key);
            if golden.has_ready(&exact_key) {
                return Some((requested_shape, exact_key, exact_lease));
            }
        }

        let canonical_key = match compute_golden_snapshot_key_for_image_with_nested_kvm(
            &self.config,
            canonical_shape.vcpus,
            canonical_shape.memory_mib,
            canonical_shape.disk_gib,
            custom_key,
            nested_kvm,
        ) {
            Ok(key) => key,
            Err(err) => {
                tracing::warn!(error = %err, "compute golden snapshot key failed");
                return None;
            }
        };
        let canonical_lease = golden.acquire_restore_lease(&canonical_key);
        if golden.has_ready(&canonical_key) {
            return Some((canonical_shape, canonical_key, canonical_lease));
        }
        golden.enqueue_capture(canonical_shape, canonical_key, custom.cloned(), nested_kvm);
        None
    }

    async fn cleanup_failed_golden_restore(
        &self,
        child: SupervisorChild,
        ctx: &GoldenRestoreCleanupCtx<'_>,
        staged_volumes_guard: Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
    ) -> bool {
        let child_stopped = if ctx.sync_stop {
            stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await
        } else {
            stop_supervisor_child(child).await;
            true
        };
        if !child_stopped {
            if let Some(guard) = staged_volumes_guard {
                guard.disarm();
            }
            crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                &self.aborted_launch_teardowns,
                ctx.vm_id,
                "golden-restore supervisor teardown did not confirm exit".to_owned(),
            );
            return false;
        }
        self.cleanup_uid_socket_root_for_vm(ctx.owner_uid, Some(ctx.holder_backed));
        if let Some(guard) = staged_volumes_guard {
            guard.rollback_now();
        } else {
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(ctx.engine_root);
        }
        if let Some(pool) = &self.dm_thin {
            let _ = pool.remove_vm_volume(ctx.vm_id);
        }
        let _ = fs::remove_dir_all(ctx.engine_root);
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_restore_golden_snapshot(
        &self,
        spec: &VmmLaunchSpec,
        claim_uid: &str,
        daemon_token: &str,
        egress_token: &str,
        inline_binding: Option<codewire_vmm_guest_probe::hosted_control::SignedInlineBinding>,
        inline_binding_fallback: Option<crate::manager::InlineBindingFallbackReason>,
        custom: Option<&CachedOciImage>,
        _on_claim_uid_selected: Option<&crate::vmm::ClaimUidSelectedCallback>,
    ) -> Option<Result<crate::vmm::VmmLaunchOutcome, WorkerError>> {
        if spec.confidential.is_some() {
            return Some(Err(WorkerError::Vmm(
                "confidential SEV-SNP VMs must never restore from golden snapshots".into(),
            )));
        }
        let volumes_dir = self.state_root.join("volumes");
        let warm_attach_volumes = !spec.extra_volumes.is_empty();
        // Confidential SEV-SNP, dm-thin block devices, and non-regular /
        // escaping volume paths fail closed to ColdBoot --disk.
        if warm_attach_volumes
            && !crate::hosted_guest_volumes::can_warm_attach_volumes(
                spec,
                &volumes_dir,
                self.dm_thin.is_some(),
            )
        {
            return None;
        }
        let golden = self.golden_snapshots.as_ref()?;
        let requested_shape = WarmPoolShape {
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
        };
        let (shape, key, _restore_lease) = self.resolve_golden_snapshot_for_restore(
            golden,
            requested_shape,
            custom,
            spec.nested_kvm,
        )?;
        golden.touch(&key);

        let golden_dir = golden.snapshot_dir(&key);
        if self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&spec.vm_id)
        {
            // Never overwrite or delete a tracked VM's persistent state disk.
            return None;
        }
        let engine_root = self.fresh_engine_root_for_slot(spec.uid_slot.slot_index);
        if let Some(pool) = &self.dm_thin {
            if crate::dm_thin::vm_lv_name(&spec.vm_id)
                .and_then(|lv| pool.lv_exists(&lv))
                .unwrap_or(false)
            {
                // Never overwrite an existing per-VM dm-thin LV on resume.
                return None;
            }
            if !pool.golden_volume_exists(&key).unwrap_or(false) {
                let _ = fs::set_permissions(&golden_dir, fs::Permissions::from_mode(0o700));
                let _ = fs::remove_dir_all(&golden_dir);
                golden.enqueue_capture(shape, key, custom.cloned(), spec.nested_kvm);
                return None;
            }
        }
        if let Err(err) =
            self.prepare_engine_root_dir(&engine_root, spec.uid_slot.uid, spec.uid_slot.gid)
        {
            return Some(Err(err));
        }

        let custom_image = match custom {
            Some(cached) => {
                let _oci_lease = self.oci_image_cache.acquire_lease_for_cached(cached);
                match stage_cached_oci_image_into_engine_root(
                    cached,
                    &engine_root,
                    spec.uid_slot.uid,
                    spec.uid_slot.gid,
                ) {
                    Ok((staged_dir, staged_erofs_layers)) => Some(MetalCustomOciImage {
                        image_ref: cached.image_ref.clone(),
                        image_disk_dir: staged_dir,
                        erofs_layer_disks: staged_erofs_layers,
                    }),
                    Err(err) => {
                        let _ = fs::remove_dir_all(&engine_root);
                        return Some(Err(err));
                    }
                }
            }
            None => None,
        };

        let t_stage = Instant::now();
        let sealed_handle = match golden.sealed_handles.get_or_verify(&key, &golden_dir) {
            Ok(handle) => handle,
            Err(err) => {
                self.invalidate_golden_snapshot(&key, &err.to_string());
                golden.enqueue_capture(shape, key, custom.cloned(), spec.nested_kvm);
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(err));
            }
        };
        if custom.is_none()
            && is_golden_manifest_stale_for_workspace_disk(
                sealed_handle.manifest(),
                &self.config.image_disk_id,
                &self.config.image_disk_build_id,
            )
        {
            self.invalidate_golden_snapshot(
                &key,
                "golden snapshot manifest image_disk build_id does not match host workspace disk",
            );
            golden.enqueue_capture(shape, key, None, spec.nested_kvm);
            let _ = fs::remove_dir_all(&engine_root);
            return None;
        }
        if !can_use_shared_prebooted_uid(
            sealed_handle.manifest().prebooted_claim_uid.as_deref(),
            inline_binding.is_some(),
        ) {
            tracing::info!(
                vm_id = %spec.vm_id,
                key = %&key[..12.min(key.len())],
                "skipping post-systemd golden snapshot restore without inline binding to avoid shared prebooted claim_uid; falling back to cold boot"
            );
            let _ = fs::remove_dir_all(&engine_root);
            return None;
        }
        let (manifest, mem_mode, created_paths) = match stage_golden_snapshot_with_sealed_handle(
            &golden_dir,
            &engine_root,
            &sealed_handle,
        ) {
            Ok(staged) => staged,
            Err(err) => {
                self.invalidate_golden_snapshot(&key, &err.to_string());
                golden.enqueue_capture(shape, key, custom.cloned(), spec.nested_kvm);
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "stage golden snapshot {}: {err}",
                    golden_dir.display()
                ))));
            }
        };
        for path in &created_paths {
            if let Err(err) =
                crate::fs_guard::chown_no_follow_if_root(path, spec.uid_slot.uid, spec.uid_slot.gid)
            {
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "fchown staged golden path {}: {err}",
                    path.display()
                ))));
            }
        }
        let workspace_block_device = if let Some(pool) = &self.dm_thin {
            if !manifest.dm_thin_backed {
                let _ = fs::remove_dir_all(&engine_root);
                return None;
            }
            let unified_disk_gib = crate::dm_thin::unified_vm_disk_gib(spec.resources.disk_gib);
            match pool.clone_from_golden_volume(
                &key,
                &spec.vm_id,
                unified_disk_gib,
                spec.uid_slot.uid,
                spec.uid_slot.gid,
            ) {
                Ok(vol) => Some(vol.device_path),
                Err(err) => {
                    let _ = fs::remove_dir_all(&engine_root);
                    return Some(Err(err));
                }
            }
        } else if manifest.dm_thin_backed {
            let _ = fs::remove_dir_all(&engine_root);
            return None;
        } else {
            None
        };
        let stage_ms = t_stage.elapsed().as_millis();
        let cleanup_dm_thin_on_err = |pool: &Option<Arc<crate::dm_thin::DmThinPool>>| {
            if let Some(pool) = pool {
                let _ = pool.remove_vm_volume(&spec.vm_id);
            }
        };

        let (hotplug_volumes_dir, staged_extra_volumes, mut staged_volumes_guard) =
            if warm_attach_volumes {
                let hotplug_dir = match crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(
                    &engine_root,
                    spec.uid_slot.uid,
                    spec.uid_slot.gid,
                ) {
                    Ok(dir) => dir,
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %spec.vm_id,
                            error = %err,
                            "failed to prepare per-VM hotplug volumes dir for golden restore; falling back to cold boot"
                        );
                        cleanup_dm_thin_on_err(&self.dm_thin);
                        let _ = fs::remove_dir_all(&engine_root);
                        return None;
                    }
                };
                match crate::hosted_guest_volumes::stage_warm_attach_volumes(
                    &spec.extra_volumes,
                    &volumes_dir,
                    &engine_root,
                    spec.uid_slot.uid,
                    spec.uid_slot.gid,
                ) {
                    Ok(staged) => {
                        let guard = crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::new(
                            engine_root.clone(),
                        );
                        (Some(hotplug_dir), staged, Some(guard))
                    }
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %spec.vm_id,
                            error = %err,
                            "failed to stage persistent volumes for golden restore; falling back to cold boot"
                        );
                        crate::hosted_guest_volumes::rollback_warm_attach_volumes(
                            &spec.extra_volumes,
                            &volumes_dir,
                            &engine_root,
                            spec.uid_slot.uid,
                            spec.uid_slot.gid,
                        );
                        cleanup_dm_thin_on_err(&self.dm_thin);
                        let _ = fs::remove_dir_all(&engine_root);
                        return None;
                    }
                }
            } else {
                (None, Vec::new(), None)
            };
        let mut engine_root_guard = FreshEngineRootGuard::armed(engine_root.clone());

        let prebooted_claim_uid = manifest.prebooted_claim_uid.clone();
        let vm_spec = MetalHostedVmSpec {
            engine_root: engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid: claim_uid.to_owned(),
            vcpus: shape.vcpus,
            memory_mib: shape.memory_mib,
            disk_gib: shape.disk_gib,
            daemon_token: daemon_token.to_owned(),
            egress_token: egress_token.to_owned(),
            custom_image,
            restore_generation: None,
            inline_binding,
            workspace_block_device,
            nested_kvm: spec.nested_kvm,
            extra_volumes: staged_extra_volumes,
            pre_resized_state_disk: false,
        };
        let mut restore_config = self.config_for_workload_supervisor().await;
        restore_config.hotplug_volumes_dir = hotplug_volumes_dir;
        let mut req_line = match serde_json::to_string(&HostedSupervisorCommand::RestoreGolden {
            config: restore_config,
            spec: vm_spec,
            manifest: Box::new(manifest),
        }) {
            Ok(line) => line,
            Err(err) => {
                crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&engine_root);
                cleanup_dm_thin_on_err(&self.dm_thin);
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(WorkerError::Vmm(format!(
                    "encode restore_golden request: {err}"
                ))));
            }
        };
        req_line.push('\n');

        let mut child = match self.spawn_workload_supervisor(
            spec,
            spec.uid_slot.uid,
            spec.uid_slot.gid,
            &engine_root,
        ) {
            Ok(child) => child,
            Err(err) => {
                crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&engine_root);
                cleanup_dm_thin_on_err(&self.dm_thin);
                let _ = fs::remove_dir_all(&engine_root);
                return Some(Err(err));
            }
        };
        let holder_backed = child.holder_metadata().is_some();
        let cleanup_ctx = GoldenRestoreCleanupCtx {
            vm_id: &spec.vm_id,
            owner_uid: spec.uid_slot.uid,
            engine_root: &engine_root,
            holder_backed,
            sync_stop: warm_attach_volumes,
        };
        let Some(mut stdin) = child.stdin.take() else {
            let _ = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            return Some(Err(WorkerError::Vmm("restore_golden stdin missing".into())));
        };
        if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
            let _ = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            return Some(Err(WorkerError::Vmm(format!(
                "write restore_golden stdin: {err}"
            ))));
        }
        if let Err(err) = stdin.flush().await {
            let _ = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            return Some(Err(WorkerError::Vmm(format!(
                "flush restore_golden stdin: {err}"
            ))));
        }

        let Some(stdout) = child.stdout.take() else {
            let _ = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            return Some(Err(WorkerError::Vmm(
                "restore_golden stdout missing".into(),
            )));
        };
        let mut reader = BufReader::new(stdout);
        let reply = match read_supervisor_reply_capturing_records(
            &mut reader,
            &self.runtime_logs,
            &spec.vm_id,
        )
        .await
        {
            Ok(None) => {
                let wait_res = child.wait().await;
                let child_stopped = wait_res.is_ok();
                let status = wait_res.ok();
                if child_stopped {
                    self.cleanup_uid_socket_root_for_vm(spec.uid_slot.uid, Some(holder_backed));
                    if let Some(guard) = staged_volumes_guard.take() {
                        guard.rollback_now();
                    } else {
                        crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(
                            &engine_root,
                        );
                    }
                    cleanup_dm_thin_on_err(&self.dm_thin);
                    let _ = fs::remove_dir_all(&engine_root);
                } else {
                    if let Some(guard) = staged_volumes_guard.take() {
                        guard.disarm();
                    }
                    crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                        &self.aborted_launch_teardowns,
                        &spec.vm_id,
                        "restore_golden supervisor wait failed after early EOF".to_owned(),
                    );
                }
                return Some(Err(WorkerError::Vmm(format!(
                    "restore_golden supervisor for {} exited before ready (status: {status:?})",
                    spec.vm_id
                ))));
            }
            Ok(Some(reply)) => reply,
            Err(err) => {
                let _ = self
                    .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                    .await;
                return Some(Err(err));
            }
        };

        let (pid, api_socket, vsock_socket, tokens_ack) = match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
                tokens_ack,
                ..
            } => (pid, api_socket, vsock_socket, tokens_ack),
            HostedSupervisorReply::Error { message } => {
                let child_stopped = child.wait().await.is_ok();
                if child_stopped {
                    self.cleanup_uid_socket_root_for_vm(spec.uid_slot.uid, Some(holder_backed));
                    if let Some(guard) = staged_volumes_guard.take() {
                        guard.rollback_now();
                    } else {
                        crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(
                            &engine_root,
                        );
                    }
                    cleanup_dm_thin_on_err(&self.dm_thin);
                    let _ = fs::remove_dir_all(&engine_root);
                } else {
                    if let Some(guard) = staged_volumes_guard.take() {
                        guard.disarm();
                    }
                    crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                        &self.aborted_launch_teardowns,
                        &spec.vm_id,
                        "restore_golden supervisor wait failed after Error reply".to_owned(),
                    );
                }
                let is_legacy_holder_key_drift = self.holder.is_some()
                    && self.runtime_cache_state.is_none()
                    && message
                        .to_ascii_lowercase()
                        .contains("golden snapshot key does not match");
                if is_stale_workspace_disk_or_golden_error(&message) && !is_legacy_holder_key_drift
                {
                    self.invalidate_golden_snapshot(&key, &message);
                    golden.enqueue_capture(shape, key, custom.cloned(), spec.nested_kvm);
                }
                return Some(Err(WorkerError::Vmm(format!(
                    "restore golden snapshot for {}: {message}",
                    spec.vm_id
                ))));
            }
            _ => {
                let _ = self
                    .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                    .await;
                return Some(Err(WorkerError::Vmm(format!(
                    "unexpected reply restoring golden snapshot for {}",
                    spec.vm_id
                ))));
            }
        };

        let uid_socket_base = self.uid_socket_base_for_child(&child);
        let (api_socket, vsock_socket, vsock_root) = match validate_supervisor_ready(
            &engine_root,
            &uid_socket_base,
            spec.uid_slot.uid,
            pid,
            &api_socket,
            &vsock_socket,
            !holder_backed,
        ) {
            Ok(paths) => paths,
            Err(err) => {
                let _ = self
                    .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                    .await;
                return Some(Err(err));
            }
        };

        let resized_compute_after_golden =
            spec.resources.vcpus != shape.vcpus || spec.resources.memory_mib != shape.memory_mib;
        let grew_disk_after_golden = spec.resources.disk_gib > shape.disk_gib;
        let pending_ram_bytes = if resized_compute_after_golden || grew_disk_after_golden {
            match trigger_standby_resize_for_claim(
                &api_socket,
                shape,
                spec.resources,
                UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
            )
            .await
            {
                Ok(pending) => pending,
                Err(err) => {
                    let _ = self
                        .cleanup_failed_golden_restore(
                            child,
                            &cleanup_ctx,
                            staged_volumes_guard.take(),
                        )
                        .await;
                    return Some(Err(err));
                }
            }
        } else {
            None
        };

        let live = SupervisorLiveBridge::spawn(
            spec.vm_id.clone(),
            stdin,
            reader,
            Arc::clone(&self.runtime_logs),
        );
        let mem_wait_fut = async {
            if let Some(target_ram_bytes) = pending_ram_bytes {
                crate::ch_api::wait_for_memory_actual_size(
                    &api_socket,
                    target_ram_bytes,
                    UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
                )
                .await?;
            }
            Ok::<(), WorkerError>(())
        };
        let post_golden_supervisor_fut = async {
            if grew_disk_after_golden {
                let target_disk_bytes = unified_state_disk_bytes(spec.resources.disk_gib);
                live.resize_state_filesystem(target_disk_bytes).await?;
            }
            if resized_compute_after_golden {
                live.update_resources(Some(spec.resources.vcpus), Some(spec.resources.memory_mib))
                    .await?;
            }
            Ok::<(), WorkerError>(())
        };
        if let Err(err) = tokio::try_join!(mem_wait_fut, post_golden_supervisor_fut) {
            if warm_attach_volumes {
                let _ = live
                    .detach_volumes_best_effort(crate::hosted_guest_sleep::DETACH_VOLUMES_TIMEOUT)
                    .await;
            }
            drop(live);
            let _ = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            return Some(Err(err));
        }
        if prebooted_claim_uid.is_some() && !tokens_ack.inline_bound {
            tracing::warn!(
                vm_id = %spec.vm_id,
                key = %&key[..12.min(key.len())],
                "post-systemd golden snapshot restore did not complete inline binding; refusing shared prebooted claim_uid and falling back to cold boot"
            );
            if warm_attach_volumes {
                let _ = live
                    .detach_volumes_best_effort(crate::hosted_guest_sleep::DETACH_VOLUMES_TIMEOUT)
                    .await;
            }
            drop(live);
            let child_stopped = self
                .cleanup_failed_golden_restore(child, &cleanup_ctx, staged_volumes_guard.take())
                .await;
            if warm_attach_volumes && !child_stopped {
                return Some(Err(WorkerError::Vmm(format!(
                    "refusing cold-boot fallback for {}: golden-restore VMM did not confirm exit",
                    spec.vm_id
                ))));
            }
            return None;
        }
        let handle = VmmHandle { pid, api_socket };
        let log_buf = child.log_buffer();
        log_buf.push_line(b"metal-v2: vm ready (mode=golden-restore)");
        self.vm_logs.attach(&spec.vm_id, log_buf);
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), (engine_root, spec.uid_slot.uid));
        engine_root_guard.defuse();
        child.disarm_drop_teardown();
        if let Some(guard) = staged_volumes_guard.take() {
            guard.disarm();
        }
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                spec.vm_id.clone(),
                ActiveHostedVm {
                    child,
                    vmm_pid: pid,
                    vsock_root,
                    vsock_socket,
                    owner_uid: spec.uid_slot.uid,
                    live,
                    has_attached_volumes: !spec.extra_volumes.is_empty(),
                },
            );
        tracing::info!(
            vm_id = %spec.vm_id,
            ?shape,
            key = %&key[..12.min(key.len())],
            post_systemd = prebooted_claim_uid.is_some(),
            inline_bound = tokens_ack.inline_bound,
            mem_mode,
            stage_ms,
            "restored VM from content-addressed golden snapshot"
        );
        Some(Ok(crate::vmm::VmmLaunchOutcome {
            handle,
            claim_uid_override: None,
            tokens_ack,
            inline_binding_fallback,
            adopted_cgroup: None,
        }))
    }

    fn record_dynamic_warm_target(
        &self,
        shape: WarmPoolShape,
        image: Option<&CachedOciImage>,
        nested_kvm: bool,
    ) {
        let Some(pool) = &self.warm_pool else {
            return;
        };
        if pool.oci_lru_max == 0 {
            return;
        }
        let now = Instant::now();
        let evicted = {
            let mut targets = pool
                .oci_targets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let evicted_keys = upsert_oci_warm_target(
                &mut targets,
                shape,
                image.cloned(),
                nested_kvm,
                now,
                pool.oci_lru_max,
            );
            let mut ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
            let mut to_stop = Vec::new();
            for key in evicted_keys {
                if let Some(queue) = ready.remove(&key) {
                    to_stop.extend(queue);
                }
            }
            if !to_stop.is_empty() {
                self.sync_warm_pool_ready_gauge(&ready);
            }
            to_stop
        };
        if !evicted.is_empty() {
            let uid_pool = Arc::clone(&pool.uid_pool);
            let cgroups = self.cgroup_manager();
            crate::vmm_teardown::spawn_background_teardown(async move {
                for standby in evicted {
                    teardown_standby_resources(
                        Some(standby.child),
                        standby.engine_root,
                        standby.standby_cgroup,
                        standby.uid_slot,
                        Arc::clone(&uid_pool),
                        cgroups.clone(),
                    )
                    .await;
                }
            });
        }
        pool.refill_notify.notify_one();
    }

    async fn reap_expired_oci_warm_targets(&self) {
        let Some(pool) = &self.warm_pool else {
            return;
        };
        let now = Instant::now();
        let expired = {
            let mut targets = pool
                .oci_targets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let expired_keys = drain_expired_oci_warm_targets(&mut targets, now, pool.oci_lru_ttl);
            if expired_keys.is_empty() {
                Vec::new()
            } else {
                let mut ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                let mut to_stop = Vec::new();
                for key in expired_keys {
                    if let Some(queue) = ready.remove(&key) {
                        to_stop.extend(queue);
                    }
                }
                if !to_stop.is_empty() {
                    self.sync_warm_pool_ready_gauge(&ready);
                }
                to_stop
            }
        };
        for standby in expired {
            tracing::info!(
                engine_root = %standby.engine_root.display(),
                "evicted idle OCI warm-pool standby VM after TTL"
            );
            teardown_standby_resources(
                Some(standby.child),
                standby.engine_root,
                standby.standby_cgroup,
                standby.uid_slot,
                Arc::clone(&pool.uid_pool),
                self.cgroup_manager(),
            )
            .await;
        }
    }

    /// Evict exited standbys from `pool.ready` so holder Pod restarts or
    /// unexpected VMM exits are replaced proactively before user creates hit
    /// them (#8109).
    async fn reap_dead_warm_standbys(&self) -> usize {
        let Some(pool) = &self.warm_pool else {
            return 0;
        };
        let mut dead: Vec<StandbySupervisor> = Vec::new();
        let mut holder_candidates: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        {
            let mut ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
            let mut removed_any = false;
            for queue in ready.values_mut() {
                let mut idx = 0;
                while idx < queue.len() {
                    if let Some(meta) = queue[idx].child.holder_metadata() {
                        if let Some(holder_vm_id) = meta.holder_vm_id {
                            holder_candidates.insert((holder_vm_id, meta.holder_vm_token));
                        }
                        idx += 1;
                    } else if matches!(queue[idx].child.try_wait(), Ok(Some(_))) {
                        if let Some(standby) = queue.remove(idx) {
                            dead.push(standby);
                            removed_any = true;
                        }
                    } else {
                        idx += 1;
                    }
                }
            }
            if removed_any {
                self.sync_warm_pool_ready_gauge(&ready);
            }
        }

        // Snapshot candidates BEFORE querying `cw-metal-holder` so standbys
        // spawned concurrently while `adopt_inventory()` is in flight are
        // never falsely evicted.
        if !holder_candidates.is_empty()
            && let Some(holder) = self.holder.as_ref().cloned()
        {
            match tokio::task::spawn_blocking(move || holder.adopt_inventory()).await {
                Ok(Ok(inventory)) => {
                    let live_holder_vms: std::collections::HashSet<(String, String)> = inventory
                        .vms
                        .into_iter()
                        .filter(|vm| !vm.tearing_down)
                        .map(|vm| (vm.vm_id, vm.holder_vm_token))
                        .collect();
                    let dead_holder_vms: std::collections::HashSet<(String, String)> =
                        holder_candidates
                            .into_iter()
                            .filter(|candidate| !live_holder_vms.contains(candidate))
                            .collect();
                    if !dead_holder_vms.is_empty() {
                        let mut ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                        let mut removed_any = false;
                        for queue in ready.values_mut() {
                            let mut idx = 0;
                            while idx < queue.len() {
                                let is_dead_holder =
                                    queue[idx].child.holder_metadata().is_some_and(|meta| {
                                        meta.holder_vm_id.as_deref().is_some_and(|id| {
                                            dead_holder_vms
                                                .contains(&(id.to_owned(), meta.holder_vm_token))
                                        })
                                    });
                                if is_dead_holder {
                                    if let Some(standby) = queue.remove(idx) {
                                        dead.push(standby);
                                        removed_any = true;
                                    }
                                } else {
                                    idx += 1;
                                }
                            }
                        }
                        if removed_any {
                            self.sync_warm_pool_ready_gauge(&ready);
                        }
                    }
                }
                Ok(Err(err)) => {
                    tracing::debug!(
                        error = %err,
                        "skipping holder warm-pool liveness sweep while holder is unreachable"
                    );
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "holder warm-pool liveness sweep task failed"
                    );
                }
            }
        }

        let evicted = dead.len();
        if evicted > 0 {
            tracing::info!(
                evicted,
                "evicted exited warm-pool standby VMs during proactive liveness sweep"
            );
            for standby in dead {
                let uid_pool = Arc::clone(&pool.uid_pool);
                let cgroups = self.cgroup_manager();
                crate::vmm_teardown::spawn_background_teardown(async move {
                    teardown_standby_resources(
                        Some(standby.child),
                        standby.engine_root,
                        standby.standby_cgroup,
                        standby.uid_slot,
                        uid_pool,
                        cgroups,
                    )
                    .await;
                });
            }
        }
        evicted
    }

    async fn warm_pool_refill_loop(self: Arc<Self>) {
        let Some(pool) = &self.warm_pool else {
            return;
        };
        let mut liveness_sweep_gate = crate::hosted_guest_warm_pool::WarmPoolLivenessSweepGate::new(
            WARM_POOL_LIVENESS_SWEEP_INTERVAL,
        );
        loop {
            if pool.paused.load(Ordering::Acquire) {
                pool.refill_notify.notified().await;
                continue;
            }
            self.reap_expired_oci_warm_targets().await;
            if liveness_sweep_gate.is_due(Instant::now()) {
                self.reap_dead_warm_standbys().await;
                liveness_sweep_gate.record_sweep(Instant::now());
            }
            let pressure_action = {
                let budget = self
                    .memory_budget
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                budget.map(|b| b.evaluate_warm_pool_pressure(b.memory_pressure()))
            };
            if pressure_action == Some(crate::memory_budget::WarmPoolPressureAction::EvictIdle) {
                let outcome = self
                    .evict_idle_warm_standbys(
                        1,
                        None,
                        crate::memory_budget::PER_VM_MEMORY_OVERHEAD_MIB,
                    )
                    .await;
                if outcome.evicted_count > 0 {
                    tracing::warn!(
                        evicted = outcome.evicted_count,
                        reclaimed_mib = outcome.reclaimed_mib,
                        "proactively evicted idle warm-pool standby under host memory pressure"
                    );
                }
                let _ =
                    tokio::time::timeout(WARM_POOL_RETRY_BACKOFF, pool.refill_notify.notified())
                        .await;
                continue;
            }
            if pressure_action == Some(crate::memory_budget::WarmPoolPressureAction::PauseRefill) {
                tracing::warn!(
                    "pausing warm-pool standby refill: host cgroup RSS/PSI guardrail active"
                );
                let _ =
                    tokio::time::timeout(WARM_POOL_RETRY_BACKOFF, pool.refill_notify.notified())
                        .await;
                continue;
            }
            if self.is_nvme_admission_pressured("warm_pool_refill").await {
                tracing::warn!(
                    "pausing warm-pool standby refill: host NVMe storage admission gate active"
                );
                let _ =
                    tokio::time::timeout(WARM_POOL_RETRY_BACKOFF, pool.refill_notify.notified())
                        .await;
                continue;
            }
            let Ok(permit) = Arc::clone(&pool.refill_semaphore).acquire_owned().await else {
                return;
            };
            let (needed, had_unadmittable_deficit) = {
                // Lock ordering invariant: acquire `oci_targets` before `ready`
                // before `in_flight_standbys` to prevent AB-BA deadlock.
                let oci_targets = pool
                    .oci_targets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                let mut effective_counts: HashMap<WarmPoolKey, usize> =
                    guard.iter().map(|(k, q)| (k.clone(), q.len())).collect();
                {
                    let in_flight = pool
                        .in_flight_standbys
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for slot in in_flight.values() {
                        *effective_counts.entry(slot.key.clone()).or_insert(0) += 1;
                    }
                }
                let budget = self
                    .memory_budget
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let warm_mib = budget.as_ref().map_or(0, |_| {
                    let ready_mib =
                        self.ready_warm_pool_memory_mib(&guard, pool.cow_working_set_mib);
                    ready_mib.saturating_add(pool.in_flight_memory_mib.load(Ordering::Acquire))
                });
                select_next_warm_pool_refill(
                    &pool.targets,
                    &oci_targets,
                    pool.oci_lru_max,
                    &effective_counts,
                    |guest_memory_mib| match &budget {
                        Some(b) => {
                            b.can_admit_warm_standby(guest_memory_mib, warm_mib, pool.memory_cap)
                        }
                        None => true,
                    },
                )
            };
            let Some((shape, custom, nested_kvm)) = needed else {
                drop(permit);
                if had_unadmittable_deficit {
                    tracing::warn!(
                        "deferring warm-pool standby refill: no deficit shape fits within node memory cap/headroom"
                    );
                    let _ = tokio::time::timeout(
                        WARM_POOL_RETRY_BACKOFF,
                        pool.refill_notify.notified(),
                    )
                    .await;
                    continue;
                }
                let next_ttl_wait = {
                    let oci_targets = pool
                        .oci_targets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    oci_targets
                        .iter()
                        .map(|t| pool.oci_lru_ttl.saturating_sub(t.last_used.elapsed()))
                        .min()
                };
                let next_sweep_wait = liveness_sweep_gate.time_until_next(Instant::now());
                let sleep_for = match next_ttl_wait {
                    Some(wait) => wait.max(Duration::from_secs(1)).min(next_sweep_wait),
                    None => next_sweep_wait,
                };
                let _ = tokio::time::timeout(sleep_for, pool.refill_notify.notified()).await;
                continue;
            };
            let key = WarmPoolKey::for_launch(
                shape,
                custom.as_ref().map(|img| img.build_id.clone()),
                nested_kvm,
            );
            if !self.can_admit_standby(shape.memory_mib) {
                drop(permit);
                tracing::warn!(
                    ?shape,
                    nested_kvm,
                    oci_image = custom.as_ref().map(|c| c.image_ref.as_str()),
                    "deferring warm-pool standby refill: insufficient memory headroom"
                );
                let _ =
                    tokio::time::timeout(WARM_POOL_RETRY_BACKOFF, pool.refill_notify.notified())
                        .await;
                continue;
            }
            let standby_footprint = crate::memory_budget::idle_warm_slot_footprint_mib(
                shape.memory_mib,
                crate::memory_budget::proportional_vmm_overhead_mib(shape.memory_mib),
                pool.cow_working_set_mib,
            );
            let in_flight_guard = InFlightStandbyMemGuard::acquire(
                Arc::clone(pool),
                standby_footprint,
                key.clone(),
                shape,
                custom.as_ref().map(|c| c.image_ref.clone()),
                nested_kvm,
            );
            let backend = Arc::clone(&self);
            let pool_for_task = Arc::clone(pool);
            tokio::spawn(async move {
                let _permit = permit;
                match backend
                    .spawn_standby_supervisor(shape, custom.as_ref(), nested_kvm)
                    .await
                {
                    Ok(standby) => {
                        backend.record_warm_pool_boot_outcome(true);
                        let keep = if custom.is_some() || nested_kvm {
                            let build_id = custom.as_ref().map(|img| img.build_id.as_str());
                            pool_for_task
                                .oci_targets
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .iter()
                                .any(|t| t.matches(shape, build_id, nested_kvm))
                        } else {
                            true
                        };
                        if keep {
                            let mut guard = pool_for_task
                                .ready
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            guard.entry(key).or_default().push_back(standby);
                            backend.sync_warm_pool_ready_gauge(&guard);
                            in_flight_guard.release_now();
                        } else {
                            teardown_standby_resources(
                                Some(standby.child),
                                standby.engine_root,
                                standby.standby_cgroup,
                                standby.uid_slot,
                                Arc::clone(&pool_for_task.uid_pool),
                                backend.cgroup_manager(),
                            )
                            .await;
                            in_flight_guard.release_now();
                        }
                    }
                    Err(err) => {
                        backend.record_warm_pool_boot_outcome(false);
                        tracing::warn!(
                            error = %err,
                            ?shape,
                            oci_image = custom.as_ref().map(|c| c.image_ref.as_str()),
                            "cw-metal-worker warm-pool standby boot failed; backing off"
                        );
                        crate::hosted_guest_warm_pool::hold_guard_through_backoff(
                            in_flight_guard,
                            WARM_POOL_RETRY_BACKOFF,
                        )
                        .await;
                    }
                }
                pool_for_task.refill_notify.notify_one();
            });
        }
    }

    fn prepare_engine_root_parent(&self, engine_root: &Path) -> Result<(), WorkerError> {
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
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(state_root: &Path) -> Self {
        let config = MetalHostedGuestConfig {
            runtime_root: state_root.join("runtime"),
            cw_binary: state_root.join("cw"),
            image_disk_dir: state_root.join("image"),
            workspace_image: "ghcr.io/example/workspace:test".to_owned(),
            image_disk_id: "img-test".to_owned(),
            image_disk_build_id: "build-test".to_owned(),
            platform_peers: vec!["127.0.0.1:443".parse().expect("valid loopback peer")],
            binding_tls_roots_dir: state_root.join("roots"),
            hosted_env: std::collections::BTreeMap::new(),
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        Self {
            state_root: state_root.to_path_buf(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool: None,
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(None),
            golden_snapshots: None,
            dm_thin: None,
            oci_image_cache: Arc::new(OciImageCacheState::new(
                state_root.join("oci-images"),
                state_root.join("oci-images-staging"),
                230_000,
                crate::hosted_guest_golden::DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
            )),
            golden_pull_vm: crate::hosted_guest_oci_pull::GoldenPullVmState::new(
                state_root.join("golden-pull-vm"),
                state_root.join("golden-pull-vm-staging"),
                crate::hosted_guest_oci_pull::GoldenPullVmConfig::disabled(),
            ),
            oci_preseed: crate::hosted_guest_oci_preseed::OciPreseedState::new(
                crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None),
            ),
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_warm_pool(mut self, pool: Arc<WarmPoolState>) -> Self {
        self.warm_pool = Some(pool);
        self
    }

    pub(crate) fn prepare_engine_root_dir(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), WorkerError> {
        self.prepare_engine_root_parent(engine_root)?;
        // Fail closed on `AlreadyExists` so a fresh standby or cold-boot
        // launch can never silently inherit or rechown another tenant's live
        // engine-root directory.
        fs::create_dir(engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        ensure_engine_root_dir_permissions(engine_root, uid, gid)?;
        Ok(())
    }

    fn prepare_existing_engine_root_dir(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), WorkerError> {
        self.prepare_engine_root_parent(engine_root)?;
        fs::create_dir_all(engine_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "create hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
        ensure_engine_root_dir_permissions(engine_root, uid, gid)?;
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
        self.seed_engine_root_state_disk(engine_root, uid, gid, disk_gib);
        Ok(())
    }

    fn prepare_existing_engine_root(
        &self,
        engine_root: &Path,
        uid: u32,
        gid: u32,
        disk_gib: u32,
    ) -> Result<(), WorkerError> {
        self.prepare_existing_engine_root_dir(engine_root, uid, gid)?;
        self.seed_engine_root_state_disk(engine_root, uid, gid, disk_gib);
        Ok(())
    }

    fn seed_engine_root_state_disk(&self, engine_root: &Path, uid: u32, gid: u32, disk_gib: u32) {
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
                    if let Err(err) = crate::fs_guard::chown_no_follow_if_root(path, uid, gid) {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "fchown cloned state disk path failed; removing seeded disk"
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
    }

    fn spawn_unprivileged_supervisor(
        &self,
        uid: u32,
        gid: u32,
        cgroup_path: Option<&Path>,
    ) -> Result<SupervisorChild, WorkerError> {
        spawn_supervisor_pair(uid, gid, cgroup_path)
    }

    fn spawn_workload_supervisor(
        &self,
        spec: &VmmLaunchSpec,
        uid: u32,
        gid: u32,
        working_dir: &Path,
    ) -> Result<SupervisorChild, WorkerError> {
        #[cfg(target_os = "linux")]
        if let Some(holder) = self.holder.as_ref() {
            let cgroup_limits = codewire_metal_holder::protocol::CgroupLimits {
                cpu_quota_us: u64::from(spec.resources.vcpus)
                    .saturating_mul(crate::cgroup::DEFAULT_CPU_PERIOD_US),
                cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(spec.resources.memory_mib),
                memory_high_bytes: Some(crate::cgroup::cgroup_memory_high_bytes(
                    spec.resources.memory_mib,
                )),
                pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            };
            let mut child = crate::hosted_guest_launcher::spawn_holder_supervisor(
                crate::hosted_guest_launcher::HolderSupervisorSpawnSpec {
                    holder,
                    holder_vm_id: &spec.vm_id,
                    role: codewire_metal_holder::protocol::VmRole::Workload,
                    uid,
                    gid,
                    working_dir,
                    cgroup_limits: Some(cgroup_limits),
                    // Hosted-guest supervisors create `<socket_base>/cw-<uid>/<hash>/vms/<uuid>/vsock/`
                    // as `uid:gid 0700` after spawn; `spawn_vm_api_proxy` binds the holder-owned
                    // `<vsock_socket>_7785` listener via `BindVsockApi` once `vsock.sock` is reported.
                    vsock_api_socket_path: None,
                    runtime_artifact_sha256: self.runtime_artifact_sha256().map(ToOwned::to_owned),
                    image_disk_build_id: Some(self.config.image_disk_build_id.clone()),
                    staged_binaries: self
                        .runtime_cache_state
                        .as_deref()
                        .map(|s| &s.staged().worker_binaries),
                },
            )?;
            child.bind_aborted_launch_teardown(
                spec.vm_id.clone(),
                Arc::clone(&self.aborted_launch_teardowns),
                None,
            );
            return Ok(child);
        }
        let _ = working_dir;
        let mut child =
            self.spawn_unprivileged_supervisor(uid, gid, spec.cgroup_path.as_deref())?;
        child.bind_aborted_launch_teardown(
            spec.vm_id.clone(),
            Arc::clone(&self.aborted_launch_teardowns),
            None,
        );
        Ok(child)
    }

    fn spawn_standby_supervisor_process(
        &self,
        shape: WarmPoolShape,
        uid: u32,
        gid: u32,
        working_dir: &Path,
        cgroup_path: Option<&Path>,
    ) -> Result<SupervisorChild, WorkerError> {
        #[cfg(target_os = "linux")]
        if let Some(holder) = self.holder.as_ref() {
            let standby_holder_vm_id = format!("standby-{}", uuid::Uuid::new_v4().simple());
            let cgroup_limits = codewire_metal_holder::protocol::CgroupLimits {
                cpu_quota_us: u64::from(shape.vcpus)
                    .saturating_mul(crate::cgroup::DEFAULT_CPU_PERIOD_US),
                cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(shape.memory_mib),
                memory_high_bytes: Some(crate::cgroup::cgroup_memory_high_bytes(shape.memory_mib)),
                pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            };
            return crate::hosted_guest_launcher::spawn_holder_supervisor(
                crate::hosted_guest_launcher::HolderSupervisorSpawnSpec {
                    holder,
                    holder_vm_id: &standby_holder_vm_id,
                    role: codewire_metal_holder::protocol::VmRole::Standby,
                    uid,
                    gid,
                    working_dir,
                    cgroup_limits: Some(cgroup_limits),
                    vsock_api_socket_path: None,
                    runtime_artifact_sha256: self.runtime_artifact_sha256().map(ToOwned::to_owned),
                    image_disk_build_id: Some(self.config.image_disk_build_id.clone()),
                    staged_binaries: self
                        .runtime_cache_state
                        .as_deref()
                        .map(|s| &s.staged().worker_binaries),
                },
            );
        }
        let _ = (shape, working_dir);
        self.spawn_unprivileged_supervisor(uid, gid, cgroup_path)
    }

    fn try_stage_golden_for_standby(
        &self,
        shape: WarmPoolShape,
        custom: Option<&CachedOciImage>,
        nested_kvm: bool,
        engine_root: &Path,
        uid: u32,
        gid: u32,
    ) -> Option<(String, GoldenSnapshotManifest)> {
        if self.dm_thin.is_some() {
            return None;
        }
        let golden = self.golden_snapshots.as_ref()?;
        let key = compute_golden_snapshot_key_for_image_with_nested_kvm(
            &self.config,
            shape.vcpus,
            shape.memory_mib,
            shape.disk_gib,
            custom.map(|c| (c.image_ref.as_str(), c.build_id.as_str())),
            nested_kvm,
        )
        .ok()?;
        let _restore_lease = golden.acquire_restore_lease(&key);
        if !golden.has_ready(&key) {
            golden.enqueue_capture(shape, key, custom.cloned(), nested_kvm);
            return None;
        }
        golden.touch(&key);
        let golden_dir = golden.snapshot_dir(&key);
        let sealed_handle = match golden.sealed_handles.get_or_verify(&key, &golden_dir) {
            Ok(handle) => handle,
            Err(err) => {
                self.invalidate_golden_snapshot(&key, &err.to_string());
                golden.enqueue_capture(shape, key, custom.cloned(), nested_kvm);
                return None;
            }
        };
        if custom.is_none()
            && is_golden_manifest_stale_for_workspace_disk(
                sealed_handle.manifest(),
                &self.config.image_disk_id,
                &self.config.image_disk_build_id,
            )
        {
            self.invalidate_golden_snapshot(
                &key,
                "golden snapshot manifest image_disk build_id does not match host workspace disk",
            );
            golden.enqueue_capture(shape, key, None, nested_kvm);
            return None;
        }
        if self.prepare_engine_root_dir(engine_root, uid, gid).is_err() {
            return None;
        }
        let (manifest, _mem_mode, created_paths) = match stage_golden_snapshot_with_sealed_handle(
            &golden_dir,
            engine_root,
            &sealed_handle,
        ) {
            Ok(staged) => staged,
            Err(err) => {
                self.invalidate_golden_snapshot(&key, &err.to_string());
                golden.enqueue_capture(shape, key, custom.cloned(), nested_kvm);
                let _ = fs::remove_dir_all(engine_root);
                tracing::warn!(
                    error = %err,
                    ?shape,
                    "stage golden snapshot for standby failed; falling back to cold standby boot"
                );
                return None;
            }
        };
        if manifest.dm_thin_backed {
            let _ = fs::remove_dir_all(engine_root);
            return None;
        }
        for path in &created_paths {
            if let Err(err) = crate::fs_guard::chown_no_follow_if_root(path, uid, gid) {
                let _ = fs::remove_dir_all(engine_root);
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "fchown staged golden standby path failed; falling back to cold standby boot"
                );
                return None;
            }
        }
        Some((key, manifest))
    }

    async fn spawn_standby_supervisor(
        &self,
        shape: WarmPoolShape,
        custom: Option<&CachedOciImage>,
        nested_kvm: bool,
    ) -> Result<StandbySupervisor, WorkerError> {
        match self
            .spawn_standby_supervisor_attempt(shape, custom, nested_kvm, true)
            .await
        {
            Ok(standby) => Ok(standby),
            Err((err, Some(failed_golden_key))) => {
                let err_msg = err.to_string();
                let is_legacy_holder_key_drift = self.holder.is_some()
                    && self.runtime_cache_state.is_none()
                    && err_msg
                        .to_ascii_lowercase()
                        .contains("golden snapshot key does not match");
                if is_stale_workspace_disk_or_golden_error(&err_msg) && !is_legacy_holder_key_drift
                {
                    self.invalidate_golden_snapshot(&failed_golden_key, &err_msg);
                    if let Some(golden) = &self.golden_snapshots {
                        golden.enqueue_capture(
                            shape,
                            failed_golden_key,
                            custom.cloned(),
                            nested_kvm,
                        );
                    }
                } else if let Some(golden) = &self.golden_snapshots {
                    golden.sealed_handles.remove(&failed_golden_key);
                }
                tracing::warn!(
                    error = %err,
                    ?shape,
                    nested_kvm,
                    oci_image = custom.as_ref().map(|c| c.image_ref.as_str()),
                    "StandbyFromGolden failed; falling back to cold Standby boot"
                );
                self.spawn_standby_supervisor_attempt(shape, custom, nested_kvm, false)
                    .await
                    .map_err(|(fallback_err, _)| fallback_err)
            }
            Err((err, None)) => Err(err),
        }
    }

    async fn spawn_standby_supervisor_attempt(
        &self,
        shape: WarmPoolShape,
        custom: Option<&CachedOciImage>,
        nested_kvm: bool,
        allow_golden: bool,
    ) -> Result<StandbySupervisor, (WorkerError, Option<String>)> {
        let pool = self
            .warm_pool
            .as_ref()
            .ok_or_else(|| (WorkerError::Vmm("warm pool not configured".into()), None))?;
        let uid_slot = pool.uid_pool.allocate().map_err(|err| (err, None))?;
        let uid = uid_slot.uid;
        let gid = uid_slot.gid;
        let standby_dir_name = pool.allocate_standby_engine_root_name();
        let engine_root = self.state_root.join("r").join(&standby_dir_name);
        let cgroups = self.cgroup_manager();

        let standby_cgroup = if self.holder.is_none()
            && let Some(ref mgr) = cgroups
        {
            let standby_cg_id = format!("warm-standby-{standby_dir_name}");
            let standby_resources = crate::types::VmResources {
                vcpus: shape.vcpus,
                memory_mib: shape.memory_mib,
                disk_gib: shape.disk_gib,
            };
            match mgr.create(&standby_cg_id, standby_resources) {
                Ok(handle) => Some(handle),
                Err(err) => {
                    pool.uid_pool.release(uid_slot);
                    return Err((err, None));
                }
            }
        } else {
            None
        };

        let staged_golden = allow_golden
            .then(|| {
                self.try_stage_golden_for_standby(shape, custom, nested_kvm, &engine_root, uid, gid)
            })
            .flatten();
        let (golden_key, golden_manifest) = match staged_golden {
            Some((key, manifest)) => (Some(key), Some(manifest)),
            None => (None, None),
        };
        if golden_manifest.is_none()
            && let Err(err) = self.prepare_engine_root(&engine_root, uid, gid, shape.disk_gib)
        {
            teardown_standby_resources(
                None,
                engine_root,
                standby_cgroup,
                uid_slot,
                Arc::clone(&pool.uid_pool),
                cgroups,
            )
            .await;
            return Err((err, None));
        }

        let custom_image = match custom {
            Some(cached) => {
                let _oci_lease = self.oci_image_cache.acquire_lease_for_cached(cached);
                match stage_cached_oci_image_into_engine_root(cached, &engine_root, uid, gid) {
                    Ok((staged_dir, staged_erofs_layers)) => Some(MetalCustomOciImage {
                        image_ref: cached.image_ref.clone(),
                        image_disk_dir: staged_dir,
                        erofs_layer_disks: staged_erofs_layers,
                    }),
                    Err(err) => {
                        teardown_standby_resources(
                            None,
                            engine_root,
                            standby_cgroup,
                            uid_slot,
                            Arc::clone(&pool.uid_pool),
                            cgroups,
                        )
                        .await;
                        return Err((err, golden_key));
                    }
                }
            }
            None => None,
        };

        let hotplug_volumes_dir = if self.dm_thin.is_none() {
            match crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(
                &engine_root,
                uid,
                gid,
            ) {
                Ok(dir) => Some(dir),
                Err(err) => {
                    teardown_standby_resources(
                        None,
                        engine_root,
                        standby_cgroup,
                        uid_slot,
                        Arc::clone(&pool.uid_pool),
                        cgroups,
                    )
                    .await;
                    return Err((err, golden_key));
                }
            }
        } else {
            None
        };

        let mut child = match self.spawn_standby_supervisor_process(
            shape,
            uid,
            gid,
            &engine_root,
            standby_cgroup.as_ref().map(|cg| cg.path.as_path()),
        ) {
            Ok(child) => child,
            Err(err) => {
                teardown_standby_resources(
                    None,
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                return Err((err, golden_key));
            }
        };
        let Some(mut stdin) = child.stdin.take() else {
            teardown_standby_resources(
                Some(child),
                engine_root,
                standby_cgroup,
                uid_slot,
                Arc::clone(&pool.uid_pool),
                cgroups,
            )
            .await;
            return Err((
                WorkerError::Vmm("standby supervisor stdin missing".into()),
                golden_key,
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            teardown_standby_resources(
                Some(child),
                engine_root,
                standby_cgroup,
                uid_slot,
                Arc::clone(&pool.uid_pool),
                cgroups,
            )
            .await;
            return Err((
                WorkerError::Vmm("standby supervisor stdout missing".into()),
                golden_key,
            ));
        };

        let claim_uid_shared = golden_manifest
            .as_ref()
            .is_some_and(|m| m.prebooted_claim_uid.is_some());
        let standby_claim_uid = golden_manifest
            .as_ref()
            .and_then(|m| m.prebooted_claim_uid.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let standby_spec = MetalHostedStandbySpec {
            engine_root: engine_root.clone(),
            vcpus: shape.vcpus,
            memory_mib: shape.memory_mib,
            disk_gib: shape.disk_gib,
            custom_image: custom_image.clone(),
            standby_claim_uid: Some(standby_claim_uid.clone()),
            workspace_block_device: None,
            nested_kvm,
            extra_volumes: Vec::new(),
        };
        let mut standby_config = self.config_for_workload_supervisor().await;
        standby_config.hotplug_volumes_dir = hotplug_volumes_dir;
        let command = match golden_manifest {
            Some(manifest) => HostedSupervisorCommand::StandbyFromGolden {
                config: standby_config,
                standby: standby_spec,
                manifest: Box::new(manifest),
            },
            None => HostedSupervisorCommand::Standby {
                config: standby_config,
                standby: standby_spec,
            },
        };
        let mut req_line = match serde_json::to_string(&command) {
            Ok(line) => line,
            Err(err) => {
                teardown_standby_resources(
                    Some(child),
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                return Err((
                    WorkerError::Vmm(format!("encode standby command: {err}")),
                    golden_key,
                ));
            }
        };
        req_line.push('\n');

        if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
            teardown_standby_resources(
                Some(child),
                engine_root,
                standby_cgroup,
                uid_slot,
                Arc::clone(&pool.uid_pool),
                cgroups,
            )
            .await;
            return Err((
                WorkerError::Vmm(format!("write standby command: {err}")),
                golden_key,
            ));
        }
        if let Err(err) = stdin.flush().await {
            teardown_standby_resources(
                Some(child),
                engine_root,
                standby_cgroup,
                uid_slot,
                Arc::clone(&pool.uid_pool),
                cgroups,
            )
            .await;
            return Err((
                WorkerError::Vmm(format!("flush standby command: {err}")),
                golden_key,
            ));
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let reply: HostedSupervisorReply = match reader.read_line(&mut line).await {
            Ok(0) => {
                let status = child.wait().await.ok();
                teardown_standby_resources(
                    None,
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                return Err((
                    WorkerError::Vmm(format!(
                        "standby supervisor exited before ready (status: {status:?})"
                    )),
                    golden_key,
                ));
            }
            Ok(_) => match serde_json::from_str(line.trim()) {
                Ok(reply) => reply,
                Err(err) => {
                    teardown_standby_resources(
                        Some(child),
                        engine_root,
                        standby_cgroup,
                        uid_slot,
                        Arc::clone(&pool.uid_pool),
                        cgroups,
                    )
                    .await;
                    return Err((
                        WorkerError::Vmm(format!("decode standby reply: {err}")),
                        golden_key,
                    ));
                }
            },
            Err(err) => {
                teardown_standby_resources(
                    Some(child),
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                return Err((
                    WorkerError::Vmm(format!("read standby reply: {err}")),
                    golden_key,
                ));
            }
        };

        match reply {
            HostedSupervisorReply::Standby {
                pid,
                prebooted,
                api_socket,
                ..
            } => {
                tracing::info!(
                    pid,
                    prebooted,
                    uid,
                    ?shape,
                    oci_image = custom.as_ref().map(|c| c.image_ref.as_str()),
                    engine_root = %engine_root.display(),
                    "warm-pool standby VM ready"
                );
                Ok(StandbySupervisor {
                    child,
                    stdin,
                    stdout: reader,
                    engine_root,
                    uid_slot,
                    standby_cgroup,
                    claim_uid: prebooted.then_some(standby_claim_uid),
                    claim_uid_shared: prebooted && claim_uid_shared,
                    custom_image,
                    api_socket,
                    base_shape: shape,
                })
            }
            HostedSupervisorReply::Error { message } => {
                let _ = child.wait().await;
                teardown_standby_resources(
                    None,
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                Err((
                    WorkerError::Vmm(format!("boot standby VM: {message}")),
                    golden_key,
                ))
            }
            _ => {
                teardown_standby_resources(
                    Some(child),
                    engine_root,
                    standby_cgroup,
                    uid_slot,
                    Arc::clone(&pool.uid_pool),
                    cgroups,
                )
                .await;
                Err((
                    WorkerError::Vmm("unexpected reply from standby supervisor".into()),
                    golden_key,
                ))
            }
        }
    }

    fn take_warm_standby(
        &self,
        key: &WarmPoolKey,
        allow_shared_prebooted_uid: bool,
    ) -> Option<StandbySupervisor> {
        let pool = self.warm_pool.as_ref()?;
        let mut popped_any = false;
        let mut live = None;
        loop {
            let next = {
                let mut guard = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                let item = guard.get_mut(key).and_then(|queue| {
                    if allow_shared_prebooted_uid {
                        queue.pop_front()
                    } else {
                        let idx = queue.iter().position(|s| !s.claim_uid_shared)?;
                        queue.remove(idx)
                    }
                });
                if item.is_some() {
                    self.sync_warm_pool_ready_gauge(&guard);
                }
                item
            };
            let Some(mut standby) = next else {
                break;
            };
            popped_any = true;
            if let Ok(Some(status)) = standby.child.try_wait() {
                tracing::info!(
                    ?key,
                    ?status,
                    engine_root = %standby.engine_root.display(),
                    "discarded exited warm-pool standby VM before claim"
                );
                let uid_pool = Arc::clone(&pool.uid_pool);
                let cgroups = self.cgroup_manager();
                crate::vmm_teardown::spawn_background_teardown(async move {
                    teardown_standby_resources(
                        Some(standby.child),
                        standby.engine_root,
                        standby.standby_cgroup,
                        standby.uid_slot,
                        uid_pool,
                        cgroups,
                    )
                    .await;
                });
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

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    async fn activate_standby(
        &self,
        mut standby: StandbySupervisor,
        spec: &VmmLaunchSpec,
        claim_uid: &str,
        daemon_token: &str,
        egress_token: &str,
        inline_binding: Option<codewire_vmm_guest_probe::hosted_control::SignedInlineBinding>,
        staged_extra_volumes: Vec<codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk>,
        pre_resized_state_disk: bool,
        mut staged_volumes_guard: Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
    ) -> Result<
        (
            SupervisorChild,
            ChildStdin,
            BufReader<ChildStdout>,
            PathBuf,
            crate::uid_pool::UidSlot,
            Option<crate::cgroup::CgroupHandle>,
            u32,
            PathBuf,
            PathBuf,
            codewire_vmm_guest_probe::hosted_control::TokensAck,
            Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
        ),
        WorkerError,
    > {
        let uid_pool = self.warm_pool.as_ref().map(|p| Arc::clone(&p.uid_pool));
        let cgroups = self.cgroup_manager();
        let vm_spec = MetalHostedVmSpec {
            engine_root: standby.engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid: claim_uid.to_owned(),
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
            daemon_token: daemon_token.to_owned(),
            egress_token: egress_token.to_owned(),
            custom_image: standby.custom_image.clone(),
            restore_generation: None,
            inline_binding,
            workspace_block_device: None,
            nested_kvm: false,
            extra_volumes: staged_extra_volumes,
            pre_resized_state_disk,
        };
        let mut line = match serde_json::to_string(&HostedSupervisorActivate { spec: vm_spec }) {
            Ok(line) => line,
            Err(err) => {
                let guard = staged_volumes_guard
                    .take()
                    .or_else(|| standby.child.take_standby_volumes_guard());
                teardown_standby_for_launch(
                    Some(standby.child),
                    true,
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                    guard,
                    &self.aborted_launch_teardowns,
                    &spec.vm_id,
                )
                .await;
                return Err(WorkerError::Vmm(format!("encode activate command: {err}")));
            }
        };
        line.push('\n');
        if let Err(err) = standby.stdin.write_all(line.as_bytes()).await {
            let guard = staged_volumes_guard
                .take()
                .or_else(|| standby.child.take_standby_volumes_guard());
            teardown_standby_for_launch(
                Some(standby.child),
                true,
                standby.engine_root,
                standby.standby_cgroup,
                standby.uid_slot,
                uid_pool,
                cgroups,
                guard,
                &self.aborted_launch_teardowns,
                &spec.vm_id,
            )
            .await;
            return Err(WorkerError::Vmm(format!("write activate command: {err}")));
        }
        if let Err(err) = standby.stdin.flush().await {
            let guard = staged_volumes_guard
                .take()
                .or_else(|| standby.child.take_standby_volumes_guard());
            teardown_standby_for_launch(
                Some(standby.child),
                true,
                standby.engine_root,
                standby.standby_cgroup,
                standby.uid_slot,
                uid_pool,
                cgroups,
                guard,
                &self.aborted_launch_teardowns,
                &spec.vm_id,
            )
            .await;
            return Err(WorkerError::Vmm(format!("flush activate stdin: {err}")));
        }

        let reply = match read_supervisor_reply_capturing_records(
            &mut standby.stdout,
            &self.runtime_logs,
            &spec.vm_id,
        )
        .await
        {
            Ok(None) => {
                let guard = staged_volumes_guard
                    .take()
                    .or_else(|| standby.child.take_standby_volumes_guard());
                let wait_res = standby.child.wait().await;
                let child_stopped = wait_res.is_ok();
                let status = wait_res.ok();
                teardown_standby_for_launch(
                    None,
                    child_stopped,
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                    guard,
                    &self.aborted_launch_teardowns,
                    &spec.vm_id,
                )
                .await;
                return Err(WorkerError::Vmm(format!(
                    "warm standby for {} exited before ready (status: {status:?})",
                    spec.vm_id
                )));
            }
            Ok(Some(reply)) => reply,
            Err(err) => {
                let guard = staged_volumes_guard
                    .take()
                    .or_else(|| standby.child.take_standby_volumes_guard());
                teardown_standby_for_launch(
                    Some(standby.child),
                    true,
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                    guard,
                    &self.aborted_launch_teardowns,
                    &spec.vm_id,
                )
                .await;
                return Err(err);
            }
        };

        match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
                tokens_ack,
                ..
            } => Ok((
                standby.child,
                standby.stdin,
                standby.stdout,
                standby.engine_root,
                standby.uid_slot,
                standby.standby_cgroup,
                pid,
                api_socket,
                vsock_socket,
                tokens_ack,
                staged_volumes_guard,
            )),
            HostedSupervisorReply::Error { message } => {
                let guard = staged_volumes_guard
                    .take()
                    .or_else(|| standby.child.take_standby_volumes_guard());
                let child_stopped = standby.child.wait().await.is_ok();
                teardown_standby_for_launch(
                    None,
                    child_stopped,
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                    guard,
                    &self.aborted_launch_teardowns,
                    &spec.vm_id,
                )
                .await;
                Err(WorkerError::Vmm(format!(
                    "activate warm standby for {}: {message}",
                    spec.vm_id
                )))
            }
            _ => {
                let guard = staged_volumes_guard
                    .take()
                    .or_else(|| standby.child.take_standby_volumes_guard());
                teardown_standby_for_launch(
                    Some(standby.child),
                    true,
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                    guard,
                    &self.aborted_launch_teardowns,
                    &spec.vm_id,
                )
                .await;
                Err(WorkerError::Vmm(format!(
                    "unexpected reply activating {}",
                    spec.vm_id
                )))
            }
        }
    }

    fn fresh_engine_root_for_slot(&self, slot_index: u32) -> PathBuf {
        // Keep path short so `<engine_root>/vms/<uuid>/vsock.sock` stays well
        // below Linux's 108-byte `sun_path` limit while giving every VM
        // incarnation a unique directory that never collides with prior tenants
        // on the same UID slot.
        let token = uuid::Uuid::new_v4().simple().to_string();
        self.state_root
            .join("r")
            .join(format!("{slot_index}-{}", &token[..8]))
    }

    /// Resolve whether `launch` is resuming a stopped/tracked VM that already
    /// owns a persistent `engine_root` (`stop_vm -> start_vm` or staged
    /// `CaptureRestore`).
    ///
    /// Returns `(engine_root, owner_uid, owner_gid, allow_fresh_fast_paths)`:
    /// only a VM already tracked in `self.engine_roots` reuses its existing
    /// `engine_root` and `owner_uid` (disabling warm-standby and
    /// golden-snapshot fast paths). A fresh `vm_id` always gets a unique
    /// per-incarnation directory and never inherits untracked disk state left
    /// behind by a previous tenant or worker restart.
    fn resolve_cold_boot_target(
        &self,
        vm_id: &str,
        uid_slot: &crate::uid_pool::UidSlot,
    ) -> (PathBuf, u32, u32, bool) {
        if let Some((existing_root, existing_uid)) = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
        {
            return (existing_root, existing_uid, existing_uid, false);
        }
        let fresh_root = self.fresh_engine_root_for_slot(uid_slot.slot_index);
        (fresh_root, uid_slot.uid, uid_slot.gid, true)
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

async fn stop_supervisor_child(child: SupervisorChild) {
    // Holder-backed failed-boot supervisors must complete `TeardownVm` before
    // returning so `ProvisioningGuard` never releases the worker shard slot
    // while `cw-metal-holder` still owns `vm_id`.
    if child.holder_metadata().is_some() {
        stop_supervisor_child_with_timeout(child, Duration::ZERO).await;
        return;
    }
    // Reap discarded warm-pool standbys and failed-boot supervisors strictly
    // asynchronously off create/burst and warm-pool refill paths (#8841).
    crate::vmm_teardown::spawn_background_teardown(async move {
        stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await;
    });
}

/// Tear down an unclaimed or failed warm-pool standby supervisor, destroy its
/// dedicated per-standby cgroup (via `cgroup.kill` + `rmdir`), remove its
/// `engine_root`, and release `uid_slot` back to `uid_pool` ONLY when cgroup
/// teardown succeeded — quarantining the slot on cgroup teardown failure so no
/// surviving process under that UID can ever collide with a future tenant.
async fn teardown_standby_resources(
    child: Option<SupervisorChild>,
    engine_root: PathBuf,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    uid_pool: Arc<crate::uid_pool::UidPool>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
) {
    teardown_standby_resources_with_volumes(
        child,
        engine_root,
        standby_cgroup,
        uid_slot,
        uid_pool,
        cgroups,
        None,
    )
    .await;
}

/// Tear down an unclaimed or failed warm-pool standby supervisor, destroy its
/// dedicated per-standby cgroup, roll back any staged warm-attach volumes
/// (unlinking per-VM hard links and re-owning canonical volumes back to the
/// caller's UID strictly AFTER VMM exit and strictly BEFORE releasing
/// `uid_slot`), remove `engine_root`, and release or quarantine `uid_slot`.
async fn teardown_standby_resources_with_volumes(
    child: Option<SupervisorChild>,
    engine_root: PathBuf,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    uid_pool: Arc<crate::uid_pool::UidPool>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
    staged_volumes_guard: Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
) -> bool {
    teardown_standby_resources_with_volumes_checked(
        child,
        true,
        engine_root,
        standby_cgroup,
        uid_slot,
        uid_pool,
        cgroups,
        staged_volumes_guard,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn teardown_standby_resources_with_volumes_checked(
    mut child: Option<SupervisorChild>,
    already_stopped: bool,
    engine_root: PathBuf,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    uid_pool: Arc<crate::uid_pool::UidPool>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
    mut staged_volumes_guard: Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
) -> bool {
    if staged_volumes_guard.is_none()
        && let Some(c) = child.as_mut()
    {
        staged_volumes_guard = c.take_standby_volumes_guard();
    }
    let uid_socket_base = child
        .as_ref()
        .and_then(SupervisorChild::holder_uid_socket_base)
        .unwrap_or_else(std::env::temp_dir);
    let child_stopped = match child {
        Some(child) => stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await,
        None => already_stopped,
    };
    let cgroup_destroyed = match (standby_cgroup, cgroups) {
        (Some(cg), Some(mgr)) => {
            let cg_path = cg.path.clone();
            tokio::task::spawn_blocking(move || match mgr.destroy(&cg) {
                Ok(()) => true,
                Err(err) => {
                    tracing::error!(
                        uid = uid_slot.uid,
                        cgroup = %cg_path.display(),
                        error = %err,
                        "standby cgroup teardown failed; quarantining warm-pool UID slot"
                    );
                    false
                }
            })
            .await
            .unwrap_or(false)
        }
        _ => true,
    };
    // Unlink staged hard links and restore canonical volume ownership back
    // away from `uid_slot.uid` strictly AFTER confirmed VMM exit and strictly
    // BEFORE returning `uid_slot` to the warm pool so a recycled standby UID
    // never owns another tenant's volume. When `!child_stopped`, disarm without
    // modifying a live VMM's inode (caller retains the `VolumeStore` lock).
    if child_stopped {
        if let Some(guard) = staged_volumes_guard {
            guard.rollback_now();
        }
        let owner_uid = uid_slot.uid;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = fs::remove_dir_all(&engine_root);
            cleanup_uid_socket_root(&uid_socket_base, owner_uid);
        })
        .await;
    } else if let Some(guard) = staged_volumes_guard {
        guard.disarm();
    }
    if child_stopped && cgroup_destroyed {
        uid_pool.release(uid_slot);
    } else {
        uid_pool.quarantine(uid_slot);
    }
    child_stopped
}

#[allow(clippy::too_many_arguments)]
async fn teardown_standby_for_launch(
    mut child: Option<SupervisorChild>,
    already_stopped: bool,
    engine_root: PathBuf,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    uid_pool: Option<Arc<crate::uid_pool::UidPool>>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
    mut staged_volumes_guard: Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
    aborted_teardowns: &crate::hosted_guest_launcher::AbortedLaunchTeardownMap,
    vm_id: &str,
) -> bool {
    if staged_volumes_guard.is_none()
        && let Some(c) = child.as_mut()
    {
        staged_volumes_guard = c.take_standby_volumes_guard();
    }
    let child_stopped = if let Some(pool) = uid_pool {
        teardown_standby_resources_with_volumes_checked(
            child,
            already_stopped,
            engine_root,
            standby_cgroup,
            uid_slot,
            pool,
            cgroups,
            staged_volumes_guard,
        )
        .await
    } else {
        let stopped = match child {
            Some(child) => stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await,
            None => already_stopped,
        };
        if stopped {
            if let Some(guard) = staged_volumes_guard {
                guard.rollback_now();
            }
            let _ = fs::remove_dir_all(&engine_root);
        } else if let Some(guard) = staged_volumes_guard {
            guard.disarm();
        }
        stopped
    };
    if !child_stopped {
        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
            aborted_teardowns,
            vm_id,
            "warm-standby supervisor teardown did not confirm exit".to_owned(),
        );
    }
    child_stopped
}

struct MemoryConvergenceStandbyCleanup {
    vm_id: String,
    child: SupervisorChild,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    runtime_logs: Arc<RuntimeLogStore>,
    warm_attach_volumes: bool,
    engine_root: PathBuf,
    updated_cgroup: Option<crate::cgroup::CgroupHandle>,
    standby_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    warm_uid_pool: Option<Arc<crate::uid_pool::UidPool>>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
}

struct GoldenRestoreCleanupCtx<'a> {
    vm_id: &'a str,
    owner_uid: u32,
    engine_root: &'a Path,
    holder_backed: bool,
    sync_stop: bool,
}

/// Tear down an already-activated warm standby after `virtio-mem` convergence
/// or a post-activation check fails: cleanly unmount hot-attached guest volumes
/// first (so fallback golden restore or cold boot never mounts a dirty ext4
/// volume), wait for confirmed standby exit (`child_stopped`), and consume
/// `staged_volumes_guard` once before releasing `standby.uid_slot`.
async fn cleanup_memory_convergence_standby(
    mut cleanup: MemoryConvergenceStandbyCleanup,
    staged_volumes_guard: &mut Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
) -> bool {
    let live = if cleanup.warm_attach_volumes {
        let live = SupervisorLiveBridge::spawn(
            cleanup.vm_id,
            cleanup.stdin,
            cleanup.stdout,
            cleanup.runtime_logs,
        );
        let _ = live
            .detach_volumes_best_effort(crate::hosted_guest_sleep::DETACH_VOLUMES_TIMEOUT)
            .await;
        Some(live)
    } else {
        drop(cleanup.stdin);
        drop(cleanup.stdout);
        None
    };
    let guard = staged_volumes_guard
        .take()
        .or_else(|| cleanup.child.take_standby_volumes_guard());
    let child_stopped = if let Some(pool) = cleanup.warm_uid_pool {
        let teardown_cgroup = if cleanup.child.holder_metadata().is_some() {
            cleanup.standby_cgroup
        } else {
            cleanup.updated_cgroup.or(cleanup.standby_cgroup)
        };
        teardown_standby_resources_with_volumes(
            Some(cleanup.child),
            cleanup.engine_root,
            teardown_cgroup,
            cleanup.uid_slot,
            pool,
            cleanup.cgroups,
            guard,
        )
        .await
    } else {
        let stopped =
            stop_supervisor_child_with_timeout(cleanup.child, SUPERVISOR_STOP_TIMEOUT).await;
        if stopped {
            if let Some(guard) = guard {
                guard.rollback_now();
            }
            // Best-effort removal of ephemeral standby runtime directory on fallback.
            let _ = fs::remove_dir_all(&cleanup.engine_root);
        } else if let Some(guard) = guard {
            guard.disarm();
        }
        stopped
    };
    if let Some(live) = live {
        live.finish_reader().await;
    }
    child_stopped
}

#[allow(clippy::too_many_arguments)]
async fn cleanup_live_standby_with_volumes(
    mut child: SupervisorChild,
    live: Arc<SupervisorLiveBridge>,
    warm_attach_volumes: bool,
    engine_root: PathBuf,
    teardown_cgroup: Option<crate::cgroup::CgroupHandle>,
    uid_slot: crate::uid_pool::UidSlot,
    warm_uid_pool: Option<Arc<crate::uid_pool::UidPool>>,
    cgroups: Option<Arc<dyn crate::cgroup::CgroupManager>>,
    staged_volumes_guard: &mut Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
    aborted_teardowns: &crate::hosted_guest_launcher::AbortedLaunchTeardownMap,
    vm_id: &str,
) -> bool {
    if warm_attach_volumes {
        let _ = live
            .detach_volumes_best_effort(crate::hosted_guest_sleep::DETACH_VOLUMES_TIMEOUT)
            .await;
    }
    let guard = staged_volumes_guard
        .take()
        .or_else(|| child.take_standby_volumes_guard());
    let child_stopped = teardown_standby_for_launch(
        Some(child),
        true,
        engine_root,
        teardown_cgroup,
        uid_slot,
        warm_uid_pool,
        cgroups,
        guard,
        aborted_teardowns,
        vm_id,
    )
    .await;
    live.finish_reader().await;
    child_stopped
}

/// Removes a freshly created `<state_root>/r/<slot>` directory when a
/// first-boot launch fails or its future is cancelled (e.g. client HTTP
/// timeout) before the VM is registered in `engine_roots` / `VmStore`.
/// Never armed when resuming a stopped VM that already owns its `engine_root`.
struct FreshEngineRootGuard {
    path: Option<PathBuf>,
}

impl FreshEngineRootGuard {
    fn armed(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarmed() -> Self {
        Self { path: None }
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for FreshEngineRootGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Err(err) = fs::remove_dir_all(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                engine_root = %path.display(),
                error = %err,
                "failed to remove orphaned fresh engine_root after aborted launch"
            );
        }
    }
}

impl HostedGuestVmmBackend {
    /// Return the node's admitted IGVM firmware artifact (`stage0.igvm` path
    /// and lockfile SHA-256 digest) from `<runtime_root>/artifacts.lock`, or
    /// `None` when not configured.
    pub fn admitted_igvm_artifact(
        &self,
    ) -> Option<crate::hosted_guest_confidential::AdmittedIgvmArtifact> {
        crate::hosted_guest_confidential::resolve_admitted_igvm_artifact(&self.config.runtime_root)
    }

    /// Return the node's admitted IGVM firmware path (`stage0.igvm`) from
    /// `<runtime_root>/artifacts.lock`, or `None` when not configured.
    pub fn admitted_igvm_path(&self) -> Option<PathBuf> {
        crate::hosted_guest_confidential::resolve_admitted_igvm_path(&self.config.runtime_root)
    }

    fn cloud_hypervisor_binary(&self) -> PathBuf {
        self.config
            .runtime_root
            .join("artifacts")
            .join("cloud-hypervisor")
    }

    fn vmm_binary_for(&self, backend: crate::types::VmmBackend) -> Result<PathBuf, WorkerError> {
        match backend {
            crate::types::VmmBackend::CloudHypervisor => Ok(self.cloud_hypervisor_binary()),
            crate::types::VmmBackend::Wirevm => {
                let path = self.config.runtime_root.join("artifacts").join("wirevm");
                if !path.is_file() {
                    return Err(WorkerError::Vmm(format!(
                        "wirevm backend requested, but {} is not staged on this node",
                        path.display()
                    )));
                }
                Ok(path)
            }
        }
    }

    #[tracing::instrument(
        name = "metal_worker.vmm_launch_confidential",
        level = "debug",
        skip_all,
        fields(vm_id = %spec.vm_id)
    )]
    async fn launch_confidential(
        &self,
        spec: &VmmLaunchSpec,
        conf: &crate::confidential::ConfidentialVmmSpec,
        claim_uid: &str,
        daemon_token: &str,
        egress_token: &str,
    ) -> Result<crate::vmm::VmmLaunchOutcome, WorkerError> {
        let had_tracked_engine_root = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&spec.vm_id);
        let (engine_root, cold_boot_uid, cold_boot_gid, _) =
            self.resolve_cold_boot_target(&spec.vm_id, &spec.uid_slot);
        // Arm cleanup before creating/populating the fresh `<state_root>/r/<slot>-<token>`
        // directory and before spawning the supervisor child so reverse drop
        // order kills the child first and removes the fresh directory on any
        // error or future cancellation. Never treat an untracked disk on a
        // fresh `vm_id` as resumable.
        let mut engine_root_guard = if had_tracked_engine_root {
            FreshEngineRootGuard::disarmed()
        } else {
            FreshEngineRootGuard::armed(engine_root.clone())
        };
        fs::create_dir_all(&engine_root).map_err(WorkerError::Io)?;
        ensure_engine_root_dir_permissions(&engine_root, cold_boot_uid, cold_boot_gid)?;

        let conf_spec = crate::hosted_guest_confidential::build_confidential_supervisor_spec(
            &engine_root,
            spec,
            conf,
            claim_uid,
            daemon_token,
            egress_token,
            cold_boot_uid,
            cold_boot_gid,
        )?;
        let mut req_line = serde_json::to_string(&HostedSupervisorCommand::ConfidentialColdBoot {
            config: self.config_for_workload_supervisor().await,
            spec: conf_spec,
        })
        .map_err(|err| {
            WorkerError::Vmm(format!("encode confidential supervisor request: {err}"))
        })?;
        req_line.push('\n');

        let mut child =
            self.spawn_workload_supervisor(spec, cold_boot_uid, cold_boot_gid, &engine_root)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::Vmm("confidential supervisor stdin missing".into()))?;
        stdin.write_all(req_line.as_bytes()).await.map_err(|err| {
            WorkerError::Vmm(format!("write confidential supervisor stdin: {err}"))
        })?;
        stdin.flush().await.map_err(|err| {
            WorkerError::Vmm(format!("flush confidential supervisor stdin: {err}"))
        })?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Vmm("confidential supervisor stdout missing".into()))?;
        let mut reader = BufReader::new(stdout);
        let reply = match read_supervisor_reply_capturing_records(
            &mut reader,
            &self.runtime_logs,
            &spec.vm_id,
        )
        .await
        {
            Ok(None) => {
                let status = child.wait().await.ok();
                return Err(WorkerError::Vmm(format!(
                    "confidential supervisor for {} exited before ready (status: {status:?})",
                    spec.vm_id
                )));
            }
            Ok(Some(reply)) => reply,
            Err(err) => {
                stop_supervisor_child(child).await;
                return Err(err);
            }
        };

        let (pid, api_socket, vsock_socket, tokens_ack) = match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
                tokens_ack,
                ..
            } => (pid, api_socket, vsock_socket, tokens_ack),
            HostedSupervisorReply::Error { message } => {
                let _ = child.wait().await;
                return Err(WorkerError::Vmm(format!(
                    "boot confidential hosted guest {}: {message}",
                    spec.vm_id
                )));
            }
            _ => {
                stop_supervisor_child(child).await;
                return Err(WorkerError::Vmm(format!(
                    "unexpected reply during confidential cold boot of {}",
                    spec.vm_id
                )));
            }
        };

        let uid_socket_base = self.uid_socket_base_for_child(&child);
        let (api_socket, vsock_socket, vsock_root) = match validate_supervisor_ready(
            &engine_root,
            &uid_socket_base,
            cold_boot_uid,
            pid,
            &api_socket,
            &vsock_socket,
            child.holder_metadata().is_none(),
        ) {
            Ok(paths) => paths,
            Err(err) => {
                stop_supervisor_child(child).await;
                return Err(err);
            }
        };

        let live = SupervisorLiveBridge::spawn(
            spec.vm_id.clone(),
            stdin,
            reader,
            Arc::clone(&self.runtime_logs),
        );
        let handle = VmmHandle { pid, api_socket };
        let log_buf = child.log_buffer();
        log_buf.push_line(b"metal-v2: vm ready (mode=confidential-cold-boot)");
        self.vm_logs.attach(&spec.vm_id, log_buf);
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), (engine_root, cold_boot_uid));
        child.disarm_drop_teardown();
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                spec.vm_id.clone(),
                ActiveHostedVm {
                    child,
                    vmm_pid: pid,
                    vsock_root,
                    vsock_socket,
                    owner_uid: cold_boot_uid,
                    live,
                    has_attached_volumes: false,
                },
            );
        engine_root_guard.defuse();
        Ok(crate::vmm::VmmLaunchOutcome {
            handle,
            claim_uid_override: None,
            tokens_ack,
            inline_binding_fallback: None,
            adopted_cgroup: None,
        })
    }
}

#[async_trait]
impl VmmBackend for HostedGuestVmmBackend {
    async fn supports_inline_async_access(&self) -> bool {
        self.supports_inline_binding_async_access().await
    }

    fn cached_inline_async_access(&self) -> bool {
        self.guest_capabilities
            .get()
            .is_some_and(|caps| caps.inline_bind_async_access)
    }

    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.launch_with_claim_uid(spec, None)
            .await
            .map(|outcome| outcome.handle)
    }

    #[tracing::instrument(
        name = "metal_worker.vmm_launch",
        level = "debug",
        skip_all,
        fields(
            vm_id = %spec.vm_id,
            launch_mode = ?spec.launch_mode,
            vcpus = spec.resources.vcpus,
            memory_mib = spec.resources.memory_mib,
        )
    )]
    async fn launch_with_claim_uid(
        &self,
        spec: &VmmLaunchSpec,
        on_claim_uid_selected: Option<crate::vmm::ClaimUidSelectedCallback>,
    ) -> Result<crate::vmm::VmmLaunchOutcome, WorkerError> {
        if spec.confidential.is_some() && !matches!(spec.launch_mode, LaunchMode::ColdBoot) {
            return Err(WorkerError::Vmm(
                "confidential SEV-SNP VMs only support ColdBoot; snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }
        if spec.nested_kvm && spec.confidential.is_some() {
            return Err(WorkerError::Vmm(
                "nested KVM is forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        if !spec.extra_volumes.is_empty() && spec.confidential.is_some() {
            return Err(WorkerError::Vmm(
                "persistent volumes are forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        if spec.nested_kvm
            && !matches!(
                spec.launch_mode,
                LaunchMode::ColdBoot | LaunchMode::CaptureRestore { .. }
            )
        {
            return Err(WorkerError::Vmm(
                "nested KVM VMs only support ColdBoot or CaptureRestore; golden snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }

        if spec.vmm_backend == crate::types::VmmBackend::Wirevm && spec.confidential.is_some() {
            return Err(WorkerError::Vmm(
                "wirevm backend does not support confidential AMD SEV-SNP guests".into(),
            ));
        }

        if matches!(spec.launch_mode, LaunchMode::UffdLazyWake { .. }) {
            let vmm_binary = self.vmm_binary_for(spec.vmm_backend)?;
            let handle = self
                .bare_uffd_vms
                .launch_bare_uffd_vmm(&vmm_binary, spec)
                .await?;
            return Ok(crate::vmm::VmmLaunchOutcome {
                handle,
                claim_uid_override: None,
                tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck::default(),
                inline_binding_fallback: None,
                adopted_cgroup: None,
            });
        }

        if matches!(spec.launch_mode, LaunchMode::ReceiveMigration) {
            let vmm_binary = self.vmm_binary_for(spec.vmm_backend)?;
            let handle = self
                .bare_uffd_vms
                .launch_bare_receive_migration_vmm(&vmm_binary, spec)
                .await?;
            return Ok(crate::vmm::VmmLaunchOutcome {
                handle,
                claim_uid_override: None,
                tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck::default(),
                inline_binding_fallback: None,
                adopted_cgroup: None,
            });
        }

        let creds_dir = spec.vm_state_dir.join("credentials");
        let daemon_token =
            crate::fs_guard::read_regular_to_string_no_follow(&creds_dir.join("daemon.token"))
                .map_err(|err| WorkerError::Credentials(format!("read daemon.token: {err}")))?
                .trim()
                .to_owned();
        let egress_token =
            crate::fs_guard::read_regular_to_string_no_follow(&creds_dir.join("egress.token"))
                .map_err(|err| WorkerError::Credentials(format!("read egress.token: {err}")))?
                .trim()
                .to_owned();
        let claim_uid =
            crate::fs_guard::read_regular_to_string_no_follow(&spec.vm_state_dir.join("claim.uid"))
                .map_err(|err| WorkerError::Vmm(format!("read claim.uid: {err}")))?
                .trim()
                .to_owned();

        if let Some(conf) = &spec.confidential {
            return self
                .launch_confidential(spec, conf, &claim_uid, &daemon_token, &egress_token)
                .await;
        }

        let (cold_boot_engine_root, cold_boot_uid, cold_boot_gid, allow_fresh_fast_paths) =
            self.resolve_cold_boot_target(&spec.vm_id, &spec.uid_slot);
        if !allow_fresh_fast_paths {
            // Defensively unlink any residual staged persistent-volume hard
            // links inside `<engine_root>/volumes` when restarting into an
            // existing `engine_root` (e.g. after an unclean VMM/worker exit),
            // so detached or re-attached volumes never retain stale hard links
            // or fail `fs_guard::chown_no_follow_if_root`.
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&cold_boot_engine_root);
        }

        let cached_oci = match spec.image_ref.as_deref() {
            Some(raw_ref) if !raw_ref.trim().is_empty() => Some(
                self.ensure_cached_oci_image(raw_ref.trim(), spec, &claim_uid, &egress_token)
                    .await?,
            ),
            _ => None,
        };

        let (effective_inline_binding, capability_fallback) = if spec.inline_binding.is_some() {
            if self.supports_inline_binding_async_access().await {
                (spec.inline_binding.clone(), None)
            } else {
                (
                    None,
                    Some(crate::manager::InlineBindingFallbackReason::GuestCapabilityUnsupported),
                )
            }
        } else {
            (None, None)
        };

        // Fast paths (warm-pool standby & golden snapshot) apply to fresh
        // ColdBoot creates with no existing engine_root / state.raw. Standard
        // file-backed persistent volumes hot-attach via `PUT /api/v1/vm.add-disk`
        // from each VM's private `<engine_root>/volumes` hard-link directory
        // (preserving per-VM Landlock & UID isolation), while `dm-thin`,
        // confidential SEV-SNP, and incompatible volume paths fail closed to
        // ColdBoot `--disk` (#9197). Both warm-pool standbys and automatic
        // content-addressed golden snapshots are keyed separately by
        // `spec.nested_kvm` so `nested=on` and `nested=off` VMs never share
        // state, while confidential SEV-SNP VMs already returned above.
        let volumes_dir = self.state_root.join("volumes");
        let warm_attach_volumes = !spec.extra_volumes.is_empty()
            && crate::hosted_guest_volumes::can_warm_attach_volumes(
                spec,
                &volumes_dir,
                self.dm_thin.is_some(),
            );
        if should_use_fresh_fast_paths(
            spec,
            allow_fresh_fast_paths,
            &volumes_dir,
            self.dm_thin.is_some(),
        ) {
            if self.dm_thin.is_none() {
                let requested_shape = WarmPoolShape {
                    vcpus: spec.resources.vcpus,
                    memory_mib: spec.resources.memory_mib,
                    disk_gib: spec.resources.disk_gib,
                };
                let universal_enabled = self
                    .warm_pool
                    .as_ref()
                    .is_some_and(|pool| pool.universal_enabled);
                let shape = canonical_warm_pool_shape(requested_shape, universal_enabled);
                if cached_oci.is_some() || spec.nested_kvm {
                    self.record_dynamic_warm_target(shape, cached_oci.as_ref(), spec.nested_kvm);
                }
                let warm_key = WarmPoolKey::for_launch(
                    shape,
                    cached_oci.as_ref().map(|oci| oci.build_id.clone()),
                    spec.nested_kvm,
                );
                if let Some(mut standby) =
                    self.take_warm_standby(&warm_key, effective_inline_binding.is_some())
                {
                    let warm_uid_pool = self
                        .warm_pool
                        .as_ref()
                        .map(|pool| Arc::clone(&pool.uid_pool));
                    standby.child.bind_aborted_launch_teardown(
                        spec.vm_id.clone(),
                        Arc::clone(&self.aborted_launch_teardowns),
                        warm_uid_pool.as_ref().map(|pool| {
                            crate::hosted_guest_launcher::StandbyAbortedCleanup {
                                engine_root: standby.engine_root.clone(),
                                uid_slot: standby.uid_slot,
                                uid_pool: Arc::clone(pool),
                                standby_cgroup: standby.standby_cgroup.clone(),
                                cgroups: self.cgroup_manager(),
                                staged_volumes_guard: None,
                            }
                        }),
                    );
                    let standby_engine_root = standby.engine_root.clone();
                    let staged_standby_volumes = if warm_attach_volumes {
                        match crate::hosted_guest_volumes::stage_warm_attach_volumes(
                            &spec.extra_volumes,
                            &volumes_dir,
                            &standby_engine_root,
                            standby.uid_slot.uid,
                            standby.uid_slot.gid,
                        ) {
                            Ok(staged) => {
                                let guard = crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::with_owner_rollback(
                                    standby_engine_root.clone(),
                                    spec.extra_volumes.clone(),
                                    volumes_dir.clone(),
                                    spec.uid_slot.uid,
                                    spec.uid_slot.gid,
                                );
                                // Keep the rollback guard inside `standby.child`'s
                                // aborted-launch cleanup whenever warm_uid_pool is
                                // active so mid-launch cancellation waits for
                                // `child_stopped` before unlinking/re-owning.
                                let outer_guard = if warm_uid_pool.is_some() {
                                    standby.child.set_standby_volumes_guard(guard);
                                    None
                                } else {
                                    Some(guard)
                                };
                                Some((standby, staged, outer_guard))
                            }
                            Err(err) => {
                                tracing::warn!(
                                    vm_id = %spec.vm_id,
                                    error = %err,
                                    "failed to stage persistent volumes for warm standby; falling back to golden/cold boot"
                                );
                                let rollback_guard = crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::with_owner_rollback(
                                    standby_engine_root.clone(),
                                    spec.extra_volumes.clone(),
                                    volumes_dir.clone(),
                                    spec.uid_slot.uid,
                                    spec.uid_slot.gid,
                                );
                                let child_stopped = teardown_standby_for_launch(
                                    Some(standby.child),
                                    true,
                                    standby.engine_root,
                                    standby.standby_cgroup,
                                    standby.uid_slot,
                                    warm_uid_pool.clone(),
                                    self.cgroup_manager(),
                                    Some(rollback_guard),
                                    &self.aborted_launch_teardowns,
                                    &spec.vm_id,
                                )
                                .await;
                                if !child_stopped {
                                    return Err(WorkerError::Vmm(format!(
                                        "refusing fallback for {}: warm standby teardown did not confirm exit after volume staging error ({err})",
                                        spec.vm_id
                                    )));
                                }
                                None
                            }
                        }
                    } else {
                        Some((standby, Vec::new(), None))
                    };
                    if let Some((standby, staged_extra_volumes, mut staged_volumes_guard)) =
                        staged_standby_volumes
                    {
                        let base_shape = standby.base_shape;
                        let needs_disk_grow = spec.resources.disk_gib > base_shape.disk_gib;
                        let needs_resize = spec.resources.vcpus != base_shape.vcpus
                            || spec.resources.memory_mib != base_shape.memory_mib
                            || needs_disk_grow;
                        let prebooted_claim_uid = standby.claim_uid.clone();
                        let standby_claim_uid_shared = standby.claim_uid_shared;
                        let activate_claim_uid = if standby_claim_uid_shared {
                            claim_uid.as_str()
                        } else {
                            select_standby_activate_claim_uid(
                                prebooted_claim_uid.as_deref(),
                                claim_uid.as_str(),
                                effective_inline_binding.is_some(),
                                on_claim_uid_selected.as_ref(),
                            )
                        };
                        let pre_resize_socket =
                            needs_resize.then(|| standby.api_socket.clone()).flatten();
                        let state_disk_pre_resized = needs_disk_grow && pre_resize_socket.is_some();
                        let pre_standby_cgroup = standby.standby_cgroup.clone().or_else(|| {
                            standby_holder_cgroup_handle(
                                standby.child.holder_metadata().as_ref(),
                                base_shape,
                            )
                        });
                        let cgroups_for_resize = self.cgroup_manager();
                        let mem_wait_socket = pre_resize_socket.clone();
                        let activate_volumes_guard = staged_volumes_guard.take();
                        let claim_res = claim_standby_trigger_then_overlap_activate(
                            (standby, activate_volumes_guard),
                            trigger_standby_cgroup_and_resize_for_claim(
                                pre_standby_cgroup,
                                cgroups_for_resize,
                                pre_resize_socket.as_deref(),
                                base_shape,
                                spec.resources,
                                UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
                            ),
                            |(standby, volumes_guard)| {
                                self.activate_standby(
                                    standby,
                                    spec,
                                    activate_claim_uid,
                                    &daemon_token,
                                    &egress_token,
                                    effective_inline_binding.clone(),
                                    staged_extra_volumes,
                                    state_disk_pre_resized,
                                    volumes_guard,
                                )
                            },
                            |target_ram_bytes| async move {
                                if let Some(socket) = mem_wait_socket.as_deref() {
                                    crate::ch_api::wait_for_memory_actual_size(
                                        socket,
                                        target_ram_bytes,
                                        UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
                                    )
                                    .await?;
                                }
                                Ok(())
                            },
                        )
                        .await;
                        match claim_res {
                            Err(
                                crate::hosted_guest_warm_pool::ClaimStandbyOverlapError::Resize {
                                    standby: (standby, volumes_guard),
                                    err,
                                },
                            ) => {
                                if let Some(cb) = &on_claim_uid_selected {
                                    cb(&claim_uid);
                                }
                                let child_stopped = teardown_standby_for_launch(
                                    Some(standby.child),
                                    true,
                                    standby.engine_root,
                                    standby.standby_cgroup,
                                    standby.uid_slot,
                                    warm_uid_pool,
                                    self.cgroup_manager(),
                                    volumes_guard,
                                    &self.aborted_launch_teardowns,
                                    &spec.vm_id,
                                )
                                .await;
                                if warm_attach_volumes && !child_stopped {
                                    return Err(WorkerError::Vmm(format!(
                                        "refusing fallback for {}: warm standby teardown did not confirm exit after resize error ({err})",
                                        spec.vm_id
                                    )));
                                }
                                tracing::warn!(
                                    vm_id = %spec.vm_id,
                                    error = %err,
                                    "warm-pool standby cgroup/live resize failed; falling back to golden/cold boot"
                                );
                            }
                            Err(
                                crate::hosted_guest_warm_pool::ClaimStandbyOverlapError::Activate(
                                    err,
                                ),
                            ) => {
                                if let Some(cb) = &on_claim_uid_selected {
                                    cb(&claim_uid);
                                }
                                if warm_attach_volumes
                                    && crate::hosted_guest_launcher::has_aborted_teardown(
                                        &self.aborted_launch_teardowns,
                                        &spec.vm_id,
                                    )
                                {
                                    return Err(err);
                                }
                                tracing::warn!(
                                    vm_id = %spec.vm_id,
                                    error = %err,
                                    "warm-pool standby activation failed; falling back to golden/cold boot"
                                );
                            }
                            Err(
                                crate::hosted_guest_warm_pool::ClaimStandbyOverlapError::MemoryConvergence {
                                    updated_cgroup,
                                    activated:
                                        (
                                            child,
                                            stdin,
                                            stdout,
                                            engine_root,
                                            uid_slot,
                                            standby_cgroup,
                                            _pid,
                                            _api_socket,
                                            _vsock_socket,
                                            _tokens_ack,
                                            mut volumes_guard,
                                        ),
                                    err,
                                },
                            ) => {
                                if let Some(cb) = &on_claim_uid_selected {
                                    cb(&claim_uid);
                                }
                                let child_stopped = cleanup_memory_convergence_standby(
                                    MemoryConvergenceStandbyCleanup {
                                        vm_id: spec.vm_id.clone(),
                                        child,
                                        stdin,
                                        stdout,
                                        runtime_logs: Arc::clone(&self.runtime_logs),
                                        warm_attach_volumes,
                                        engine_root,
                                        updated_cgroup,
                                        standby_cgroup,
                                        uid_slot,
                                        warm_uid_pool,
                                        cgroups: self.cgroup_manager(),
                                    },
                                    &mut volumes_guard,
                                )
                                .await;
                                if !child_stopped {
                                    crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                                        &self.aborted_launch_teardowns,
                                        &spec.vm_id,
                                        format!(
                                            "warm standby teardown did not confirm exit after MemoryConvergence ({err})"
                                        ),
                                    );
                                    if warm_attach_volumes {
                                        return Err(WorkerError::Vmm(format!(
                                            "refusing fallback for {}: warm standby teardown did not confirm exit after virtio-mem convergence failure ({err})",
                                            spec.vm_id
                                        )));
                                    }
                                }
                                tracing::warn!(
                                    vm_id = %spec.vm_id,
                                    error = %err,
                                    "warm-pool standby virtio-mem convergence failed after Activate; falling back to golden/cold boot"
                                );
                            }
                            Ok((
                                updated_cg,
                                (
                                    mut child,
                                    stdin,
                                    stdout,
                                    engine_root,
                                    uid_slot,
                                    standby_cgroup,
                                    pid,
                                    api_socket,
                                    vsock_socket,
                                    tokens_ack,
                                    mut staged_volumes_guard,
                                ),
                            )) => {
                                let owner_uid = uid_slot.uid;
                                let post_resize_res: Result<
                                    Option<crate::cgroup::CgroupHandle>,
                                    WorkerError,
                                > = if needs_resize && pre_resize_socket.is_none() {
                                    resize_standby_for_claim(
                                        &api_socket,
                                        base_shape,
                                        spec.resources,
                                        UNIVERSAL_CLAIM_RESIZE_TIMEOUT,
                                    )
                                    .await
                                    .map(|()| updated_cg.or(standby_cgroup.clone()))
                                } else {
                                    Ok(updated_cg.or(standby_cgroup.clone()))
                                };
                                match post_resize_res {
                                    Err(err) => {
                                        if let Some(cb) = &on_claim_uid_selected {
                                            cb(&claim_uid);
                                        }
                                        let child_stopped = cleanup_memory_convergence_standby(
                                            MemoryConvergenceStandbyCleanup {
                                                vm_id: spec.vm_id.clone(),
                                                child,
                                                stdin,
                                                stdout,
                                                runtime_logs: Arc::clone(&self.runtime_logs),
                                                warm_attach_volumes,
                                                engine_root,
                                                updated_cgroup: None,
                                                standby_cgroup,
                                                uid_slot,
                                                warm_uid_pool,
                                                cgroups: self.cgroup_manager(),
                                            },
                                            &mut staged_volumes_guard,
                                        )
                                        .await;
                                        if !child_stopped {
                                            crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                                                &self.aborted_launch_teardowns,
                                                &spec.vm_id,
                                                format!(
                                                    "warm standby teardown did not confirm exit after post-activate resize error ({err})"
                                                ),
                                            );
                                            if warm_attach_volumes {
                                                return Err(WorkerError::Vmm(format!(
                                                    "refusing fallback for {}: warm standby teardown did not confirm exit after post-activate resize failure ({err})",
                                                    spec.vm_id
                                                )));
                                            }
                                        }
                                        tracing::warn!(
                                            vm_id = %spec.vm_id,
                                            error = %err,
                                            "warm-pool standby cgroup/live resize failed; falling back to golden/cold boot"
                                        );
                                    }
                                    Ok(effective_standby_cgroup) => {
                                        let uid_socket_base =
                                            self.uid_socket_base_for_child(&child);
                                        let (api_socket, vsock_socket, vsock_root) =
                                            match validate_supervisor_ready(
                                                &engine_root,
                                                &uid_socket_base,
                                                owner_uid,
                                                pid,
                                                &api_socket,
                                                &vsock_socket,
                                                child.holder_metadata().is_none(),
                                            ) {
                                                Ok(paths) => paths,
                                                Err(err) => {
                                                    if let Some(cb) = &on_claim_uid_selected {
                                                        cb(&claim_uid);
                                                    }
                                                    let teardown_cgroup =
                                                        if child.holder_metadata().is_some() {
                                                            standby_cgroup
                                                        } else {
                                                            effective_standby_cgroup
                                                        };
                                                    let child_stopped =
                                                        cleanup_memory_convergence_standby(
                                                            MemoryConvergenceStandbyCleanup {
                                                                vm_id: spec.vm_id.clone(),
                                                                child,
                                                                stdin,
                                                                stdout,
                                                                runtime_logs: Arc::clone(
                                                                    &self.runtime_logs,
                                                                ),
                                                                warm_attach_volumes,
                                                                engine_root,
                                                                updated_cgroup: None,
                                                                standby_cgroup: teardown_cgroup,
                                                                uid_slot,
                                                                warm_uid_pool,
                                                                cgroups: self.cgroup_manager(),
                                                            },
                                                            &mut staged_volumes_guard,
                                                        )
                                                        .await;
                                                    if !child_stopped {
                                                        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                                                            &self.aborted_launch_teardowns,
                                                            &spec.vm_id,
                                                            format!(
                                                                "warm standby teardown did not confirm exit after validate_supervisor_ready error ({err})"
                                                            ),
                                                        );
                                                    }
                                                    return Err(err);
                                                }
                                            };
                                        // Adopt the standby's existing cgroup in-place
                                        // whenever one was provisioned and updated to
                                        // `spec.resources`, avoiding cross-cgroup PID
                                        // migration on the warm-claim hot path. Fall
                                        // back to PID migration only when no standby
                                        // cgroup exists.
                                        let adopted_cgroup = if let Some(adopted_cg) =
                                            effective_standby_cgroup
                                        {
                                            Some(adopted_cg)
                                        } else if let Some(holder_meta) = child.holder_metadata() {
                                            // Holder-backed standby already lives inside its
                                            // holder-owned cgroup (`<holder_cgroup_root>/vm-<id>`);
                                            // adopt its path for telemetry and skip worker-local
                                            // PID migration.
                                            holder_meta.cgroup_path.map(|path| {
                                                crate::cgroup::CgroupHandle {
                                                    path,
                                                    cpu_quota_us: u64::from(spec.resources.vcpus)
                                                        .saturating_mul(
                                                            crate::cgroup::DEFAULT_CPU_PERIOD_US,
                                                        ),
                                                    cpu_period_us:
                                                        crate::cgroup::DEFAULT_CPU_PERIOD_US,
                                                    memory_max_bytes:
                                                        crate::cgroup::cgroup_memory_max_bytes(
                                                            spec.resources.memory_mib,
                                                        ),
                                                    pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                                                }
                                            })
                                        } else {
                                            if let Some(target_cgroup_path) =
                                                spec.cgroup_path.as_deref()
                                            {
                                                let mut required_pids = vec![pid];
                                                if let Some(sup_pid) = child.id()
                                                    && sup_pid != pid
                                                {
                                                    required_pids.push(sup_pid);
                                                }
                                                let optional_pids: Vec<u32> =
                                                    child.vmm_launcher_pid().into_iter().collect();
                                                let target_cg_owned =
                                                    target_cgroup_path.to_path_buf();
                                                let migrate_res = tokio::task::spawn_blocking(
                                                    move || {
                                                        crate::cgroup::migrate_standby_into_vm_cgroup(
                                                            None,
                                                            &target_cg_owned,
                                                            &required_pids,
                                                            &optional_pids,
                                                        )
                                                    },
                                                )
                                                .await
                                                .map_err(|err| {
                                                    WorkerError::Cgroup(format!(
                                                        "warm-pool cgroup migration task failed: {err}"
                                                    ))
                                                })
                                                .and_then(|res| res);
                                                if let Err(err) = migrate_res {
                                                    if let Some(cb) = &on_claim_uid_selected {
                                                        cb(&claim_uid);
                                                    }
                                                    let child_stopped =
                                                        cleanup_memory_convergence_standby(
                                                            MemoryConvergenceStandbyCleanup {
                                                                vm_id: spec.vm_id.clone(),
                                                                child,
                                                                stdin,
                                                                stdout,
                                                                runtime_logs: Arc::clone(
                                                                    &self.runtime_logs,
                                                                ),
                                                                warm_attach_volumes,
                                                                engine_root,
                                                                updated_cgroup: None,
                                                                standby_cgroup: None,
                                                                uid_slot,
                                                                warm_uid_pool,
                                                                cgroups: self.cgroup_manager(),
                                                            },
                                                            &mut staged_volumes_guard,
                                                        )
                                                        .await;
                                                    if !child_stopped {
                                                        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                                                            &self.aborted_launch_teardowns,
                                                            &spec.vm_id,
                                                            format!(
                                                                "warm standby teardown did not confirm exit after cgroup migration error ({err})"
                                                            ),
                                                        );
                                                    }
                                                    return Err(err);
                                                }
                                            }
                                            None
                                        };
                                        let live = SupervisorLiveBridge::spawn(
                                            spec.vm_id.clone(),
                                            stdin,
                                            stdout,
                                            Arc::clone(&self.runtime_logs),
                                        );
                                        let disk_resize_res = if needs_disk_grow
                                            && !tokens_ack.state_filesystem_resized
                                        {
                                            let target_disk_bytes =
                                                unified_state_disk_bytes(spec.resources.disk_gib);
                                            live.resize_state_filesystem(target_disk_bytes).await
                                        } else {
                                            Ok(())
                                        };
                                        match disk_resize_res {
                                            Err(err) => {
                                                if let Some(cb) = &on_claim_uid_selected {
                                                    cb(&claim_uid);
                                                }
                                                let teardown_cgroup =
                                                    if child.holder_metadata().is_some() {
                                                        None
                                                    } else {
                                                        adopted_cgroup
                                                    };
                                                let child_stopped =
                                                    cleanup_live_standby_with_volumes(
                                                        child,
                                                        live,
                                                        warm_attach_volumes,
                                                        engine_root,
                                                        teardown_cgroup,
                                                        uid_slot,
                                                        warm_uid_pool,
                                                        self.cgroup_manager(),
                                                        &mut staged_volumes_guard,
                                                        &self.aborted_launch_teardowns,
                                                        &spec.vm_id,
                                                    )
                                                    .await;
                                                if warm_attach_volumes && !child_stopped {
                                                    return Err(WorkerError::Vmm(format!(
                                                        "refusing fallback for {}: warm standby teardown did not confirm exit after guest resize2fs failure ({err})",
                                                        spec.vm_id
                                                    )));
                                                }
                                                tracing::warn!(
                                                    vm_id = %spec.vm_id,
                                                    base_disk_gib = base_shape.disk_gib,
                                                    target_disk_gib = spec.resources.disk_gib,
                                                    error = %err,
                                                    "warm-pool standby guest online resize2fs failed; falling back to golden/cold boot"
                                                );
                                            }
                                            Ok(())
                                                if standby_claim_uid_shared
                                                    && !tokens_ack.inline_bound =>
                                            {
                                                let teardown_cgroup =
                                                    if child.holder_metadata().is_some() {
                                                        None
                                                    } else {
                                                        adopted_cgroup
                                                    };
                                                let child_stopped =
                                                    cleanup_live_standby_with_volumes(
                                                        child,
                                                        live,
                                                        warm_attach_volumes,
                                                        engine_root,
                                                        teardown_cgroup,
                                                        uid_slot,
                                                        warm_uid_pool,
                                                        self.cgroup_manager(),
                                                        &mut staged_volumes_guard,
                                                        &self.aborted_launch_teardowns,
                                                        &spec.vm_id,
                                                    )
                                                    .await;
                                                if warm_attach_volumes && !child_stopped {
                                                    return Err(WorkerError::Vmm(format!(
                                                        "refusing fallback for {}: warm standby teardown did not confirm exit after inline-binding fallback",
                                                        spec.vm_id
                                                    )));
                                                }
                                                tracing::warn!(
                                                    vm_id = %spec.vm_id,
                                                    "golden-backed warm standby did not complete inline binding; refusing shared prebooted claim_uid and falling back to cold boot"
                                                );
                                            }
                                            Ok(()) => {
                                                let claim_uid_override =
                                                    finalize_standby_claim_uid_override(
                                                        prebooted_claim_uid,
                                                        tokens_ack.inline_bound,
                                                        on_claim_uid_selected.as_ref(),
                                                    );
                                                let effective_claim_uid = claim_uid_override
                                                    .as_deref()
                                                    .unwrap_or(claim_uid.as_str());
                                                let handle = VmmHandle { pid, api_socket };
                                                let log_buf = child.log_buffer();
                                                log_buf.push_line(
                                                    b"metal-v2: vm ready (mode=warm-standby)",
                                                );
                                                self.vm_logs.attach(&spec.vm_id, log_buf);
                                                self.standby_uid_slots
                                                    .lock()
                                                    .unwrap_or_else(PoisonError::into_inner)
                                                    .insert(spec.vm_id.clone(), uid_slot);
                                                self.engine_roots
                                                    .lock()
                                                    .unwrap_or_else(PoisonError::into_inner)
                                                    .insert(
                                                        spec.vm_id.clone(),
                                                        (engine_root, owner_uid),
                                                    );
                                                child.disarm_drop_teardown();
                                                if let Some(guard) = staged_volumes_guard.take() {
                                                    guard.disarm();
                                                }
                                                self.vms
                                                    .lock()
                                                    .unwrap_or_else(PoisonError::into_inner)
                                                    .insert(
                                                        spec.vm_id.clone(),
                                                        ActiveHostedVm {
                                                            child,
                                                            vmm_pid: pid,
                                                            vsock_root,
                                                            vsock_socket,
                                                            owner_uid,
                                                            live,
                                                            has_attached_volumes:
                                                                warm_attach_volumes,
                                                        },
                                                    );
                                                tracing::info!(
                                                    vm_id = %spec.vm_id,
                                                    claim_uid = %effective_claim_uid,
                                                    inline_bound = tokens_ack.inline_bound,
                                                    warm_volumes = spec.extra_volumes.len(),
                                                    ?shape,
                                                    ?requested_shape,
                                                    resized_on_claim = needs_resize,
                                                    adopted_standby_cgroup =
                                                        adopted_cgroup.is_some(),
                                                    "claimed pre-booted warm-pool standby VM"
                                                );
                                                return Ok(crate::vmm::VmmLaunchOutcome {
                                                    handle,
                                                    claim_uid_override,
                                                    tokens_ack,
                                                    inline_binding_fallback: capability_fallback,
                                                    adopted_cgroup,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Fast path 2: restore from a content-addressed post-systemd golden
            // snapshot (0 idle RAM, eliminates both kernel+initrd and
            // pre-systemd boot tax). Works for both the baked systemd image and
            // cached custom OCI images.
            if let Some(res) = self
                .try_restore_golden_snapshot(
                    spec,
                    &claim_uid,
                    &daemon_token,
                    &egress_token,
                    effective_inline_binding.clone(),
                    capability_fallback,
                    cached_oci.as_ref(),
                    on_claim_uid_selected.as_ref(),
                )
                .await
            {
                match res {
                    Ok(outcome) => {
                        return Ok(outcome);
                    }
                    Err(err) => {
                        if let Some(cb) = &on_claim_uid_selected {
                            cb(&claim_uid);
                        }
                        if warm_attach_volumes
                            && crate::hosted_guest_launcher::has_aborted_teardown(
                                &self.aborted_launch_teardowns,
                                &spec.vm_id,
                            )
                        {
                            return Err(err);
                        }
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
        let mut engine_root_guard = if allow_fresh_fast_paths {
            FreshEngineRootGuard::armed(engine_root.clone())
        } else {
            FreshEngineRootGuard::disarmed()
        };
        // Backward-compatible fallback: if a file-backed capture was staged
        // into `engine_root` (`state.raw` exists) on a `dm-thin` node and no
        // per-VM thin LV was cloned for it, boot/restore directly from the
        // staged `state.raw` rather than creating a blank thin LV over it.
        let use_dm_thin_for_launch = match &self.dm_thin {
            Some(pool) => {
                let is_file_backed_capture =
                    matches!(spec.launch_mode, LaunchMode::CaptureRestore { .. })
                        && metal_hosted_state_disk_exists(&engine_root)
                        && crate::dm_thin::vm_lv_name(&spec.vm_id)
                            .and_then(|lv| pool.lv_exists(&lv))
                            .map(|exists| !exists)
                            .unwrap_or(false);
                !is_file_backed_capture
            }
            None => false,
        };
        let workspace_block_device = if use_dm_thin_for_launch && let Some(pool) = &self.dm_thin {
            if allow_fresh_fast_paths {
                self.prepare_engine_root_dir(&engine_root, cold_boot_uid, cold_boot_gid)?;
            } else {
                self.prepare_existing_engine_root_dir(&engine_root, cold_boot_uid, cold_boot_gid)?;
            }
            // Unified disk size includes workspace + docker + root headroom (matches
            // `PodSettings::unified_disk_bytes()`), rounded up to whole GiB.
            let unified_disk_gib = crate::dm_thin::unified_vm_disk_gib(spec.resources.disk_gib);
            let vol =
                pool.ensure_vm_volume(&spec.vm_id, unified_disk_gib, cold_boot_uid, cold_boot_gid)?;
            tracing::info!(
                vm_id = %spec.vm_id,
                lv_name = %vol.lv_name,
                device = %vol.device_path.display(),
                size_gib = vol.size_gib,
                cloned_from_template = vol.cloned_from_template,
                reused_existing = vol.reused_existing,
                "provisioned dm-thin block device for hosted guest"
            );
            Some(vol.device_path)
        } else {
            if allow_fresh_fast_paths {
                self.prepare_engine_root(
                    &engine_root,
                    cold_boot_uid,
                    cold_boot_gid,
                    spec.resources.disk_gib,
                )?;
            } else {
                self.prepare_existing_engine_root(
                    &engine_root,
                    cold_boot_uid,
                    cold_boot_gid,
                    spec.resources.disk_gib,
                )?;
            }
            None
        };
        let custom_image = match &cached_oci {
            Some(cached) => {
                let _oci_lease = self.oci_image_cache.acquire_lease_for_cached(cached);
                let (staged_dir, staged_erofs_layers) = stage_cached_oci_image_into_engine_root(
                    cached,
                    &engine_root,
                    cold_boot_uid,
                    cold_boot_gid,
                )?;
                Some(MetalCustomOciImage {
                    image_ref: cached.image_ref.clone(),
                    image_disk_dir: staged_dir,
                    erofs_layer_disks: staged_erofs_layers,
                })
            }
            None => None,
        };

        let vm_spec = MetalHostedVmSpec {
            engine_root: engine_root.clone(),
            vm_id: spec.vm_id.clone(),
            claim_uid,
            vcpus: spec.resources.vcpus,
            memory_mib: spec.resources.memory_mib,
            disk_gib: spec.resources.disk_gib,
            daemon_token,
            egress_token,
            custom_image,
            restore_generation: spec.restore_generation,
            // Forward `SignedInlineBinding` on non-confidential ColdBoot as well
            // as `restore_generation` restores so the guest skips the outbound
            // TLS `BindWorkspace` round trip. Confidential SEV-SNP VMs already
            // returned via `launch_confidential` and are strictly excluded here.
            inline_binding: select_cold_boot_inline_binding(
                spec.confidential.is_some(),
                effective_inline_binding.as_ref(),
            ),
            workspace_block_device,
            nested_kvm: spec.nested_kvm,
            extra_volumes: spec
                .extra_volumes
                .iter()
                .map(
                    |vol| codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk {
                        path: vol.host_path.clone(),
                        serial: vol.serial.clone(),
                        mount_path: vol.mount_path.clone(),
                        read_only: vol.read_only,
                        direct: vol.direct_io,
                    },
                )
                .collect(),
            pre_resized_state_disk: false,
        };
        let mut cold_boot_cfg = self.config_for_workload_supervisor().await;
        cold_boot_cfg.use_wirevm = spec.vmm_backend == crate::types::VmmBackend::Wirevm;
        let mut req_line = serde_json::to_string(&HostedSupervisorCommand::ColdBoot {
            config: cold_boot_cfg,
            spec: vm_spec,
        })
        .map_err(|err| WorkerError::Vmm(format!("encode hosted supervisor request: {err}")))?;
        req_line.push('\n');

        let mut child =
            self.spawn_workload_supervisor(spec, cold_boot_uid, cold_boot_gid, &engine_root)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::Vmm("hosted supervisor stdin missing".into()))?;
        stdin
            .write_all(req_line.as_bytes())
            .await
            .map_err(|err| WorkerError::Vmm(format!("write hosted supervisor stdin: {err}")))?;
        stdin
            .flush()
            .await
            .map_err(|err| WorkerError::Vmm(format!("flush hosted supervisor stdin: {err}")))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Vmm("hosted supervisor stdout missing".into()))?;
        let mut reader = BufReader::new(stdout);
        let sync_stop_on_err = !spec.extra_volumes.is_empty();
        let reply = match read_supervisor_reply_capturing_records(
            &mut reader,
            &self.runtime_logs,
            &spec.vm_id,
        )
        .await
        {
            Ok(None) => {
                let wait_res = child.wait().await;
                if sync_stop_on_err && wait_res.is_err() {
                    crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                        &self.aborted_launch_teardowns,
                        &spec.vm_id,
                        "cold-boot supervisor wait failed after early EOF".to_owned(),
                    );
                }
                let status = wait_res.ok();
                return Err(WorkerError::Vmm(format!(
                    "hosted supervisor for {} exited before ready (status: {status:?})",
                    spec.vm_id
                )));
            }
            Ok(Some(reply)) => reply,
            Err(err) => {
                if sync_stop_on_err {
                    if !stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await {
                        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                            &self.aborted_launch_teardowns,
                            &spec.vm_id,
                            format!(
                                "cold-boot supervisor stop unconfirmed after read error: {err}"
                            ),
                        );
                    }
                } else {
                    stop_supervisor_child(child).await;
                }
                return Err(err);
            }
        };

        let (pid, api_socket, vsock_socket, tokens_ack) = match reply {
            HostedSupervisorReply::Ready {
                pid,
                api_socket,
                vsock_socket,
                tokens_ack,
                ..
            } => (pid, api_socket, vsock_socket, tokens_ack),
            HostedSupervisorReply::Error { message } => {
                if sync_stop_on_err && child.wait().await.is_err() {
                    crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                        &self.aborted_launch_teardowns,
                        &spec.vm_id,
                        format!("cold-boot supervisor wait failed after boot error: {message}"),
                    );
                } else if !sync_stop_on_err {
                    let _ = child.wait().await;
                }
                return Err(WorkerError::Vmm(format!(
                    "boot hosted guest {}: {message}",
                    spec.vm_id
                )));
            }
            _ => {
                if sync_stop_on_err {
                    if !stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await {
                        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                            &self.aborted_launch_teardowns,
                            &spec.vm_id,
                            "cold-boot supervisor stop unconfirmed after unexpected reply"
                                .to_owned(),
                        );
                    }
                } else {
                    stop_supervisor_child(child).await;
                }
                return Err(WorkerError::Vmm(format!(
                    "unexpected reply during cold boot of {}",
                    spec.vm_id
                )));
            }
        };

        let uid_socket_base = self.uid_socket_base_for_child(&child);
        let (api_socket, vsock_socket, vsock_root) = match validate_supervisor_ready(
            &engine_root,
            &uid_socket_base,
            cold_boot_uid,
            pid,
            &api_socket,
            &vsock_socket,
            child.holder_metadata().is_none(),
        ) {
            Ok(paths) => paths,
            Err(err) => {
                if sync_stop_on_err {
                    if !stop_supervisor_child_with_timeout(child, SUPERVISOR_STOP_TIMEOUT).await {
                        crate::hosted_guest_launcher::record_unconfirmed_aborted_teardown(
                            &self.aborted_launch_teardowns,
                            &spec.vm_id,
                            format!(
                                "cold-boot supervisor stop unconfirmed after validate_supervisor_ready error: {err}"
                            ),
                        );
                    }
                } else {
                    stop_supervisor_child(child).await;
                }
                return Err(err);
            }
        };

        let live = SupervisorLiveBridge::spawn(
            spec.vm_id.clone(),
            stdin,
            reader,
            Arc::clone(&self.runtime_logs),
        );
        let handle = VmmHandle { pid, api_socket };
        let log_buf = child.log_buffer();
        log_buf.push_line(b"metal-v2: vm ready (mode=cold-boot)");
        self.vm_logs.attach(&spec.vm_id, log_buf);
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), (engine_root, cold_boot_uid));
        engine_root_guard.defuse();
        child.disarm_drop_teardown();
        let mut guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            spec.vm_id.clone(),
            ActiveHostedVm {
                child,
                vmm_pid: pid,
                vsock_root,
                vsock_socket,
                owner_uid: cold_boot_uid,
                live,
                has_attached_volumes: !spec.extra_volumes.is_empty(),
            },
        );
        let cold_boot_fallback = if spec.inline_binding.is_some() && !tokens_ack.inline_bound {
            Some(
                capability_fallback
                    .unwrap_or(crate::manager::InlineBindingFallbackReason::GuestAckFalse),
            )
        } else {
            None
        };
        Ok(crate::vmm::VmmLaunchOutcome {
            handle,
            claim_uid_override: None,
            tokens_ack,
            inline_binding_fallback: cold_boot_fallback,
            adopted_cgroup: None,
        })
    }

    async fn pause(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_pause(&handle.api_socket).await
    }

    async fn trim_guest_filesystems(
        &self,
        vm_id: &str,
        budget: Duration,
    ) -> Result<(), WorkerError> {
        let live = {
            let guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(vm_id).map(|active| Arc::clone(&active.live))
        };
        if let Some(live) = live
            && !live.has_exited()
            && !live.may_be_paused()
        {
            live.trim_filesystems(budget).await?;
        }
        Ok(())
    }

    async fn upgrade_vmm(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        spec: &crate::vmm::VmmUpgradeSpec,
    ) -> Result<crate::vmm::VmmUpgradeOutcome, WorkerError> {
        let live = {
            let guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(vm_id).map(|active| Arc::clone(&active.live))
        }
        .or_else(|| {
            let guard = self
                .adopted_vms
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .get(vm_id)
                .and_then(|adopted| adopted.live.as_ref().map(Arc::clone))
        });
        let live = live.ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "VM {vm_id} does not have an active supervisor control bridge for in-place VMM upgrade"
            ))
        })?;
        let outcome = live.upgrade_vmm(spec).await?;
        let updated_active = {
            let mut guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(active) = guard.get_mut(vm_id) {
                active.vmm_pid = outcome.new_pid;
                active.vsock_socket = outcome.vsock_socket.clone();
                true
            } else {
                false
            }
        };
        if !updated_active {
            let mut guard = self
                .adopted_vms
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(adopted) = guard.get_mut(vm_id) {
                adopted.vmm_pid = outcome.new_pid;
                adopted.vsock_socket = outcome.vsock_socket.clone();
            }
        }
        Ok(outcome)
    }

    fn default_vmm_upgrade_binary(&self) -> Option<PathBuf> {
        let candidate = self
            .config
            .runtime_root
            .join("artifacts")
            .join("cloud-hypervisor");
        candidate.exists().then_some(candidate)
    }

    fn allowed_vmm_upgrade_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        let mut push_unique = |path: PathBuf| {
            if path.is_absolute() && !roots.contains(&path) {
                roots.push(path);
            }
        };
        push_unique(self.config.runtime_root.clone());
        if let Some(parent) = self.config.runtime_root.parent()
            && parent.file_name().and_then(|n| n.to_str())
                == Some(crate::runtime_cache::RUNTIME_CACHE_DIR_NAME)
        {
            push_unique(parent.to_path_buf());
        }
        if let Some(cache_state) = self.runtime_cache_state.as_ref() {
            push_unique(cache_state.cache().cache_root().to_path_buf());
        }
        roots
    }

    async fn resume(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_resume(&handle.api_socket).await
    }

    async fn resize(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        let live = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|vm| Arc::clone(&vm.live));
        crate::hosted_guest_warm_pool::resize_live_vm_and_sync_supervisor(
            vm_id,
            &handle.api_socket,
            desired_vcpus,
            desired_memory_mib,
            ch_api::DEFAULT_CH_API_TIMEOUT,
            || async move {
                if let Some(live) = live {
                    live.update_resources(desired_vcpus, desired_memory_mib)
                        .await?;
                }
                Ok(())
            },
        )
        .await
    }

    async fn resize_disk(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        disk_gib: u32,
    ) -> Result<crate::vmm::DiskResizeOutcome, WorkerError> {
        // dm-thin volumes resize offline via LVM2 lvextend + e2fsck + resize2fs.
        if self.dm_thin.is_some() {
            return Ok(crate::vmm::DiskResizeOutcome::RequiresRestart);
        }
        let live = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|vm| Arc::clone(&vm.live));
        let Some(live) = live else {
            return Ok(crate::vmm::DiskResizeOutcome::RequiresRestart);
        };
        let target_bytes = unified_state_disk_bytes(disk_gib);
        if let Err(err) = ch_api::vm_resize_disk(
            &handle.api_socket,
            STATE_DISK_CH_ID,
            target_bytes,
            ch_api::DEFAULT_CH_API_TIMEOUT,
        )
        .await
        {
            tracing::warn!(
                vm_id = %vm_id,
                disk_gib,
                error = %err,
                "Cloud Hypervisor vm.resize-disk failed; falling back to offline disk resize on restart"
            );
            return Ok(crate::vmm::DiskResizeOutcome::RequiresRestart);
        }
        if let Err(err) = live.resize_state_filesystem(target_bytes).await {
            tracing::warn!(
                vm_id = %vm_id,
                disk_gib,
                error = %err,
                "guest online resize2fs failed after vm.resize-disk; falling back to offline disk resize on restart"
            );
            return Ok(crate::vmm::DiskResizeOutcome::RequiresRestart);
        }
        Ok(crate::vmm::DiskResizeOutcome::AppliedOnline)
    }

    #[tracing::instrument(
        name = "metal_worker.vmm_snapshot",
        level = "debug",
        skip_all,
        fields(vm_id = _vm_id)
    )]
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

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        if self.bare_uffd_vms.teardown(vm_id, handle).await {
            return Ok(());
        }
        let active = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let adopted = if active.is_none() {
            self.adopted_vms
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(vm_id)
        } else {
            None
        };
        let tracked_root = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|(engine_root, _)| engine_root.clone());
        if let Some(active) = active {
            let hibernate_armed = active.live.is_hibernate_armed();
            let timeout = if hibernate_armed {
                SUPERVISOR_HIBERNATE_STOP_TIMEOUT
            } else {
                SUPERVISOR_STOP_TIMEOUT
            };
            let started = std::time::Instant::now();
            let holder_backed = active.child.holder_metadata().is_some();
            // Preserve `<state_root>/r/<slot>` so a subsequent `start_vm`
            // resumes with the VM's persisted workspace state disk intact.
            stop_supervisor_child_with_timeout(active.child, timeout).await;
            active.live.finish_reader().await;
            self.cleanup_uid_socket_root_for_vm(active.owner_uid, Some(holder_backed));
            tracing::info!(
                vm_id = %vm_id,
                hibernate_armed,
                timeout_secs = timeout.as_secs(),
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "stopped hosted guest supervisor"
            );
        } else if let Some(adopted) = adopted {
            crate::vmm_teardown::shutdown_ch_api_cleanly(
                &handle.api_socket,
                crate::vmm_teardown::CH_SHUTDOWN_API_TIMEOUT,
            )
            .await;
            if let Some(holder) = self.holder.as_ref() {
                let timeout_ms =
                    u64::try_from(SUPERVISOR_STOP_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
                let holder_id = adopted.metadata.effective_holder_vm_id(vm_id).to_owned();
                holder
                    .teardown_vm_async(holder_id, Some(timeout_ms))
                    .await?;
            }
            self.cleanup_uid_socket_root_for_vm(adopted.owner_uid, Some(true));
        }
        // Unlink any staged persistent-volume hard links inside
        // `<engine_root>/volumes` synchronously after VMM exit while
        // preserving `engine_root` itself for subsequent restart, so canonical
        // volume `st_nlink` drops back to 1 immediately and detached or
        // re-attached volumes never retain stale hard links or fail
        // `fs_guard::chown_no_follow_if_root`.
        if let Some(ref engine_root) = tracked_root {
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(engine_root);
        }
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        let _ = self.bare_uffd_vms.teardown(vm_id, handle).await;
        let active = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let adopted = self
            .adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let tracked_root = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let owner_uid = active
            .as_ref()
            .map(|a| a.owner_uid)
            .or_else(|| adopted.as_ref().map(|a| a.owner_uid))
            .or_else(|| tracked_root.as_ref().map(|(_, uid)| *uid));
        let holder_backed = active
            .as_ref()
            .map(|a| a.child.holder_metadata().is_some())
            .or_else(|| adopted.as_ref().map(|_| true));
        let mut teardown_ok = true;
        if let Some(active) = active {
            // If persistent volumes are attached, cleanly sync and unmount them
            // inside the guest before fast `vm.shutdown` so immediate reattach
            // observes clean ext4 state (#8109). If guest detach fails or times
            // out, skip `request_destroy` + immediate `vm.shutdown` and fall
            // back to a graceful supervisor stop so guest ACPI poweroff flushes
            // and unmounts every ext4 filesystem instead of dropping dirty RAM.
            let fast_destroy = if active.has_attached_volumes {
                matches!(
                    active
                        .live
                        .detach_volumes_best_effort(
                            crate::hosted_guest_sleep::DETACH_VOLUMES_TIMEOUT,
                        )
                        .await,
                    crate::hosted_guest_sleep::DetachVolumesOutcome::Detached
                )
            } else {
                true
            };
            if fast_destroy {
                // Destroy permanently discards guest state: tell the supervisor
                // to skip guest ACPI poweroff and hibernation, issue a clean
                // Cloud Hypervisor vm.shutdown + vmm.shutdown so KVM fds close
                // in userspace, and allow a bounded SIGTERM grace window before
                // SIGKILL (and cgroup.kill immediately after).
                active.live.request_destroy().await;
                crate::vmm_teardown::shutdown_ch_api_cleanly(
                    &handle.api_socket,
                    crate::vmm_teardown::CH_SHUTDOWN_API_TIMEOUT,
                )
                .await;
                teardown_ok =
                    stop_supervisor_child_with_timeout(active.child, SUPERVISOR_DESTROY_TIMEOUT)
                        .await;
            } else {
                tracing::warn!(
                    vm_id = %vm_id,
                    "guest detach_volumes did not confirm clean unmount; falling back to graceful supervisor stop to preserve persistent volume data"
                );
                teardown_ok =
                    stop_supervisor_child_with_timeout(active.child, SUPERVISOR_STOP_TIMEOUT).await;
                if !teardown_ok {
                    crate::vmm_teardown::shutdown_ch_api_cleanly(
                        &handle.api_socket,
                        crate::vmm_teardown::CH_SHUTDOWN_API_TIMEOUT,
                    )
                    .await;
                }
            }
            active.live.finish_reader().await;
        } else if let Some(adopted) = adopted
            && let Some(holder) = self.holder.as_ref()
        {
            crate::vmm_teardown::shutdown_ch_api_cleanly(
                &handle.api_socket,
                crate::vmm_teardown::CH_SHUTDOWN_API_TIMEOUT,
            )
            .await;
            let timeout_ms =
                u64::try_from(SUPERVISOR_DESTROY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
            let holder_id = adopted.metadata.effective_holder_vm_id(vm_id).to_owned();
            holder
                .teardown_vm_async(holder_id, Some(timeout_ms))
                .await?;
        }
        if !teardown_ok {
            return Err(WorkerError::Vmm(format!(
                "failed to confirm hosted guest supervisor exit while destroying {vm_id}"
            )));
        }
        // Remove the per-UID socket root synchronously after the supervisor
        // exits and before `destroy` returns so the UID slot is never recycled
        // with a residual socket directory.
        if let Some(owner_uid) = owner_uid {
            self.cleanup_uid_socket_root_for_vm(owner_uid, holder_backed);
        }
        self.runtime_logs.remove(vm_id);
        self.vm_logs.remove(vm_id);
        // Unlink any staged persistent-volume hard links inside
        // `<engine_root>/volumes` synchronously after VMM exit and before
        // moving `engine_root` to trash or detaching volumes so canonical
        // volume `nlink` drops back to 1 immediately.
        if let Some((ref engine_root, _)) = tracked_root {
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(engine_root);
        }
        // Atomically move the VM's engine_root into `<state_root>/trash/<uuid>`
        // synchronously before returning (and before `uid_slot` is released) so
        // immediate slot reuse can never observe prior tenant state. Only
        // recursive deletion of the trashed directory runs asynchronously.
        let trashed_root = if let Some((engine_root, _owner_uid)) = tracked_root {
            crate::vmm_teardown::move_engine_root_to_trash(&self.state_root, &engine_root).map_err(
                |err| {
                    WorkerError::Vmm(format!(
                        "move engine_root {} to trash for {}: {err}",
                        engine_root.display(),
                        vm_id
                    ))
                },
            )?
        } else {
            None
        };
        let dm_thin = self.dm_thin.clone();
        let vm_id_owned = vm_id.to_owned();
        if trashed_root.is_some() || dm_thin.is_some() {
            // Offload recursive trash removal and dm-thin LV cleanup strictly
            // off the caller path once the supervisor has exited and the
            // engine_root has been atomically moved into trash (#8841).
            crate::vmm_teardown::spawn_background_teardown(async move {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(trash_dir) = trashed_root
                        && let Err(err) = fs::remove_dir_all(&trash_dir)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(
                            vm_id = %vm_id_owned,
                            trash_dir = %trash_dir.display(),
                            error = %err,
                            "failed to remove trashed engine_root during background destroy"
                        );
                    }
                    if let Some(pool) = dm_thin
                        && let Err(err) = pool.remove_vm_volume(&vm_id_owned)
                    {
                        tracing::warn!(
                            vm_id = %vm_id_owned,
                            error = %err,
                            "failed to remove dm-thin LV during destroy"
                        );
                    }
                })
                .await;
            });
        }
        Ok(())
    }

    async fn counters(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
    ) -> Result<crate::ch_api::VmCounters, WorkerError> {
        ch_api::vm_counters(&handle.api_socket).await
    }

    fn is_vmm_exited(&self, vm_id: &str, handle: &VmmHandle) -> bool {
        {
            let mut vms = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(active) = vms.get_mut(vm_id) {
                if active.vmm_pid != handle.pid {
                    return false;
                }
                if active.child.holder_metadata().is_some() {
                    // Holder-backed VMs run in `cw-metal-holder`'s PID namespace;
                    // rely on the reattached supervisor stdout event bridge
                    // rather than probing `/proc/<pid>` in worker's namespace.
                    return active.live.has_exited();
                }
                return active.live.has_exited()
                    || matches!(active.child.try_wait(), Ok(Some(_)))
                    || crate::vmm_teardown::is_pid_exited_or_zombie(handle.pid);
            }
        }
        {
            let adopted = self
                .adopted_vms
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = adopted.get(vm_id) {
                if entry.vmm_pid != handle.pid {
                    return false;
                }
                let has_launcher = entry.metadata.launcher_pid.is_some();
                let holder_id = entry.metadata.effective_holder_vm_id(vm_id).to_owned();
                drop(adopted);
                #[cfg(target_os = "linux")]
                if let Some(holder) = self.holder.as_ref() {
                    return match holder.vm_status(&holder_id) {
                        Ok(status) => {
                            !status.alive || (has_launcher && status.ch_pid != Some(handle.pid))
                        }
                        Err(err) => {
                            tracing::warn!(
                                vm_id,
                                error = %err,
                                "holder VmStatus failed for adopted VM during is_vmm_exited"
                            );
                            false
                        }
                    };
                }
                return crate::vmm_teardown::is_pid_exited_or_zombie(handle.pid);
            }
        }
        self.bare_uffd_vms.is_exited(vm_id, handle.pid)
    }

    fn supports_external_uffd_restore(&self) -> bool {
        true
    }

    fn uses_host_disk_artifact(&self) -> bool {
        false
    }

    fn uses_host_netns(&self) -> bool {
        false
    }

    #[tracing::instrument(
        name = "metal_worker.vmm_restore_uffd",
        level = "debug",
        skip_all,
        fields(vm_id = _vm_id)
    )]
    async fn restore_uffd(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        source_dir: &Path,
        uffd_socket: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_restore_with_uffd(
            &handle.api_socket,
            source_dir,
            uffd_socket,
            true,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(fs::metadata("/proc/self/pagemap").is_ok())
    }

    fn verify_sev_snp(&self) -> bool {
        crate::confidential::probe_host_sev_snp() && self.admitted_igvm_path().is_some()
    }

    fn confinement_posture(
        &self,
        spec: &VmmLaunchSpec,
        io_limits: crate::vmm::DiskIoLimits,
    ) -> crate::admission::VmmConfinementPosture {
        let ch_bin = self.cloud_hypervisor_binary();
        crate::vmm::CloudHypervisorArgs::derive_confinement_posture(&ch_bin, spec, Some(io_limits))
    }

    fn tap_interface(&self, vm_id: &str) -> Option<crate::vmm::VmTapInterface> {
        let ifname = match self.egress_interface.as_deref() {
            Some(name) => name.to_owned(),
            // In split-Pod holder mode, `cw-metal-holder` resolves its own
            // Pod netns default egress netdev when `ifname` is empty.
            None if self.holder.is_some() => String::new(),
            None => return None,
        };
        let owner_uid = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|active| active.owner_uid)
            .or_else(|| {
                self.adopted_vms
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(vm_id)
                    .map(|adopted| adopted.owner_uid)
            })?;
        Some(crate::vmm::VmTapInterface::HostEgressUid { ifname, owner_uid })
    }

    fn supervisor_pid(&self, vm_id: &str) -> Option<u32> {
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .and_then(|active| active.child.id())
            .or_else(|| {
                self.adopted_vms
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(vm_id)
                    .map(|adopted| adopted.metadata.supervisor_pid)
            })
            .or_else(|| self.bare_uffd_vms.pid(vm_id))
    }

    fn holder_vm_metadata(&self, vm_id: &str) -> Option<crate::holder_client::HolderVmMetadata> {
        self.vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .and_then(|active| active.child.holder_metadata())
            .or_else(|| {
                self.adopted_vms
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(vm_id)
                    .map(|adopted| adopted.metadata.clone())
            })
    }

    fn reserve_adopted_standby_uid(&self, vm_id: &str, uid: u32) -> Result<(), WorkerError> {
        let Some(pool) = self.warm_pool.as_ref() else {
            return Ok(());
        };
        if !pool.uid_pool.contains_uid(uid) {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted distinct VMM uid {uid} is outside warm_pool UID range"
            )));
        }
        let Some(slot) = pool.uid_pool.reserve_uid_if_in_range(uid) else {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted standby uid {uid} is already in use or quarantined in warm_pool"
            )));
        };
        self.standby_uid_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), slot);
        Ok(())
    }

    fn quarantine_adopted_standby_uid(&self, vm_id: &str, uid: u32) {
        {
            let mut slots = self
                .standby_uid_slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if slots.get(vm_id).is_some_and(|slot| slot.uid == uid) {
                slots.remove(vm_id);
            }
        }
        self.quarantine_standby_uid(uid);
    }

    fn register_adopted_vm(&self, vm_id: &str, adopted: crate::vmm::AdoptedVmmRegistration) {
        let vsock_root = adopted
            .vsock_socket
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| adopted.vsock_socket.clone());
        if let Some(engine_root) = adopted.engine_root {
            self.engine_roots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(vm_id.to_owned(), (engine_root, adopted.owner_uid));
        }
        if let Some(pool) = self.warm_pool.as_ref() {
            let already_reserved = self
                .standby_uid_slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(vm_id)
                .is_some_and(|slot| slot.uid == adopted.owner_uid);
            if !already_reserved {
                if let Some(slot) = pool.uid_pool.reserve_uid_if_in_range(adopted.owner_uid) {
                    self.standby_uid_slots
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(vm_id.to_owned(), slot);
                } else {
                    pool.uid_pool.quarantine_uid_if_in_range(adopted.owner_uid);
                }
            }
        }
        #[cfg(target_os = "linux")]
        let live = match (adopted.supervisor_stdin, adopted.supervisor_stdout) {
            (Some(stdin_fd), Some(stdout_fd)) if tokio::runtime::Handle::try_current().is_ok() => {
                match SupervisorLiveBridge::spawn_from_reattached_fds(
                    vm_id.to_owned(),
                    stdin_fd,
                    stdout_fd,
                    Arc::clone(&self.runtime_logs),
                ) {
                    Ok(bridge) => Some(bridge),
                    Err(err) => {
                        tracing::warn!(
                            vm_id,
                            error = %err,
                            "failed rebuilding SupervisorLiveBridge for adopted VM"
                        );
                        None
                    }
                }
            }
            _ => None,
        };
        #[cfg(not(target_os = "linux"))]
        let live = None;
        self.adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                vm_id.to_owned(),
                AdoptedHostedVm {
                    metadata: adopted.metadata,
                    vmm_pid: adopted.vmm_pid,
                    vsock_root,
                    vsock_socket: adopted.vsock_socket,
                    owner_uid: adopted.owner_uid,
                    live,
                },
            );
    }

    fn unregister_adopted_vm(&self, vm_id: &str) {
        self.adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
    }

    fn quarantine_standby_uid(&self, uid: u32) {
        if let Some(pool) = self.warm_pool.as_ref() {
            pool.uid_pool.quarantine_uid_if_in_range(uid);
        }
    }

    async fn start_supervisor_direct_udp(
        &self,
        vm_id: &str,
        spec: crate::direct_udp::SupervisorDirectUdpSpec,
    ) -> Result<bool, WorkerError> {
        let live = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|active| Arc::clone(&active.live));
        let Some(live) = live else {
            return Ok(false);
        };
        live.start_direct_udp(spec).await?;
        Ok(true)
    }

    fn auxiliary_supervisor_pids(&self, vm_id: &str) -> Vec<u32> {
        if let Some(pid) = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .and_then(|active| active.child.vmm_launcher_pid())
        {
            return vec![pid];
        }
        self.adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .and_then(|adopted| adopted.metadata.launcher_pid)
            .into_iter()
            .collect()
    }

    fn vmm_owner_uid(&self, vm_id: &str) -> Option<u32> {
        if let Some(uid) = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|active| active.owner_uid)
        {
            return Some(uid);
        }
        if let Some(uid) = self
            .adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|adopted| adopted.owner_uid)
        {
            return Some(uid);
        }
        if let Some(uid) = self
            .standby_uid_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|slot| slot.uid)
        {
            return Some(uid);
        }
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|(_, owner_uid)| *owner_uid)
    }

    fn vsock_socket(&self, vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
        if let Some(active) = self
            .vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
        {
            return Some((
                active.vsock_root.clone(),
                active.vsock_socket.clone(),
                active.owner_uid,
            ));
        }
        self.adopted_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|adopted| {
                (
                    adopted.vsock_root.clone(),
                    adopted.vsock_socket.clone(),
                    adopted.owner_uid,
                )
            })
    }

    fn vm_volume_root(&self, vm_id: &str) -> Option<PathBuf> {
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|(root, _)| root.clone())
    }

    fn writable_disk_path(&self, vm_id: &str) -> Option<PathBuf> {
        if let Some(pool) = &self.dm_thin
            && let Ok(lv) = crate::dm_thin::vm_lv_name(vm_id)
            && pool.lv_exists(&lv).unwrap_or(false)
            && let Ok(path) = pool.lv_device_path(&lv)
        {
            return Some(path);
        }
        let root = self.vm_volume_root(vm_id)?;
        let state_disk =
            codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(&root);
        state_disk.exists().then_some(state_disk)
    }

    fn prepare_restored_volume_root(
        &self,
        vm_id: &str,
        uid_slot: &crate::uid_pool::UidSlot,
    ) -> Result<Option<PathBuf>, WorkerError> {
        let slot_root = self.fresh_engine_root_for_slot(uid_slot.slot_index);
        if slot_root.exists() {
            let _ = fs::remove_dir_all(&slot_root);
        }
        self.prepare_engine_root_dir(&slot_root, uid_slot.uid, uid_slot.gid)?;
        self.engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), (slot_root.clone(), uid_slot.uid));
        Ok(Some(slot_root))
    }

    fn cleanup_restored_volume_root(&self, vm_id: &str) {
        if let Some((root, owner_uid)) = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id)
        {
            let _ = fs::remove_dir_all(&root);
            self.cleanup_uid_socket_root_for_vm(owner_uid, None);
        }
    }

    fn clearing_binary(&self) -> Option<PathBuf> {
        Some(self.config.cw_binary.clone())
    }

    async fn wake_if_paused(&self, vm_id: &str) -> Result<(), WorkerError> {
        let live = {
            let guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(vm_id).map(|active| Arc::clone(&active.live))
        };
        if let Some(live) = live
            && live.may_be_paused()
        {
            live.wake().await?;
        }
        Ok(())
    }

    async fn wake_force(&self, vm_id: &str) -> Result<(), WorkerError> {
        let live = {
            let guard = self.vms.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(vm_id).map(|active| Arc::clone(&active.live))
        };
        if let Some(live) = live {
            live.wake().await?;
        }
        Ok(())
    }

    fn runtime_logs_since(&self, vm_id: &str, since: Duration, limit_bytes: usize) -> Vec<u8> {
        self.runtime_logs.read_since(vm_id, since, limit_bytes)
    }

    fn vm_logs_tail(&self, vm_id: &str, tail_lines: usize, max_bytes: usize) -> Vec<u8> {
        self.vm_logs.tail(vm_id, tail_lines, max_bytes)
    }

    fn erofs_cache_roots(&self) -> Option<(PathBuf, PathBuf)> {
        Some((
            self.oci_image_cache.cache_root.clone(),
            self.oci_image_cache.erofs_layer_cache_dir(),
        ))
    }

    fn scheduler_hints(&self) -> (Vec<crate::types::WarmPoolSlotHint>, Vec<String>) {
        let mut warm_pool = Vec::new();
        let mut warm_pool_images = Vec::new();
        if let Some(pool) = self.warm_pool.as_ref() {
            let mut oci_ref_by_build = HashMap::new();
            {
                let targets = pool
                    .oci_targets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for target in targets.iter() {
                    if let Some(image) = &target.image {
                        warm_pool_images.push(image.image_ref.clone());
                        oci_ref_by_build.insert(image.build_id.clone(), image.image_ref.clone());
                    }
                }
            }
            {
                let ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
                for (key, queue) in ready.iter() {
                    if queue.is_empty() {
                        continue;
                    }
                    let image_ref = key.oci_build_id.as_ref().and_then(|build_id| {
                        queue
                            .front()
                            .and_then(|s| s.custom_image.as_ref().map(|c| c.image_ref.clone()))
                            .or_else(|| oci_ref_by_build.get(build_id).cloned())
                    });
                    if let Some(ref img) = image_ref {
                        warm_pool_images.push(img.clone());
                    }
                    let (max_vcpus, max_memory_mib, max_disk_gib) =
                        if pool.universal_enabled && is_universal_warm_pool_eligible(key.shape) {
                            (
                                Some(UNIVERSAL_WARM_POOL_MAX_VCPUS),
                                Some(UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB),
                                Some(UNIVERSAL_WARM_POOL_MAX_DISK_GIB),
                            )
                        } else {
                            (None, None, None)
                        };
                    warm_pool.push(crate::types::WarmPoolSlotHint {
                        vcpus: key.shape.vcpus,
                        memory_mib: key.shape.memory_mib,
                        disk_gib: key.shape.disk_gib,
                        max_vcpus,
                        max_memory_mib,
                        max_disk_gib,
                        image_ref,
                        nested_kvm: key.nested_kvm,
                        ready_count: u32::try_from(queue.len()).unwrap_or(u32::MAX),
                    });
                }
            }
        }
        let golden_images = self
            .golden_snapshots
            .as_ref()
            .map(GoldenSnapshotState::ready_image_refs_mru)
            .unwrap_or_default();
        let oci_cache_images = self.oci_image_cache.ready_image_refs_mru();
        let cached_images = collect_bounded_cached_oci_images(
            warm_pool_images,
            golden_images,
            oci_cache_images,
            MAX_SCHEDULER_HINT_CACHED_OCI_IMAGES,
        );
        (warm_pool, cached_images)
    }

    fn warm_pool_cow_working_set_mib(&self) -> u32 {
        self.warm_pool.as_ref().map_or(
            crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            |pool| pool.cow_working_set_mib,
        )
    }

    fn warm_pool_memory_mib(&self, _per_vm_overhead_mib: u32) -> u32 {
        let Some(pool) = self.warm_pool.as_ref() else {
            return 0;
        };
        let ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
        let ready_mib = self.ready_warm_pool_memory_mib(&ready, pool.cow_working_set_mib);
        let in_flight_mib = pool.in_flight_memory_mib.load(Ordering::Acquire);
        ready_mib.saturating_add(in_flight_mib)
    }

    async fn evict_idle_warm_standbys(
        &self,
        target_reclaim_mib: u32,
        preserve: Option<&crate::vmm::WarmStandbyEvictionPreserve>,
        per_vm_overhead_mib: u32,
    ) -> crate::vmm::WarmStandbyEvictionOutcome {
        let Some(pool) = self.warm_pool.as_ref() else {
            return crate::vmm::WarmStandbyEvictionOutcome::default();
        };
        let (victims, reclaimed_mib) = {
            let oci_targets = pool
                .oci_targets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let oci_ref_by_build: HashMap<&str, &str> = oci_targets
                .iter()
                .filter_map(|t| {
                    t.image
                        .as_ref()
                        .map(|img| (img.build_id.as_str(), img.image_ref.as_str()))
                })
                .collect();
            let mut ready = pool.ready.lock().unwrap_or_else(PoisonError::into_inner);
            let candidates: Vec<
                crate::hosted_guest_warm_pool::WarmQueueEvictionCandidate<WarmPoolKey>,
            > = ready
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .map(|(key, q)| {
                    let image_ref = key.oci_build_id.as_ref().and_then(|build_id| {
                        q.front()
                            .and_then(|s| s.custom_image.as_ref().map(|c| c.image_ref.clone()))
                            .or_else(|| {
                                oci_ref_by_build
                                    .get(build_id.as_str())
                                    .map(|s| (*s).to_owned())
                            })
                    });
                    let (max_vcpus, max_memory_mib, max_disk_gib) =
                        if pool.universal_enabled && is_universal_warm_pool_eligible(key.shape) {
                            (
                                Some(UNIVERSAL_WARM_POOL_MAX_VCPUS),
                                Some(UNIVERSAL_WARM_POOL_MAX_MEMORY_MIB),
                                Some(UNIVERSAL_WARM_POOL_MAX_DISK_GIB),
                            )
                        } else {
                            (None, None, None)
                        };
                    crate::hosted_guest_warm_pool::WarmQueueEvictionCandidate {
                        key: key.clone(),
                        vcpus: key.shape.vcpus,
                        memory_mib: key.shape.memory_mib,
                        disk_gib: key.shape.disk_gib,
                        max_vcpus,
                        max_memory_mib,
                        max_disk_gib,
                        is_custom_oci: key.oci_build_id.is_some(),
                        image_ref,
                        nested_kvm: key.nested_kvm,
                        ready_count: q.len(),
                    }
                })
                .collect();
            let picks = crate::hosted_guest_warm_pool::select_idle_eviction_keys(
                &candidates,
                target_reclaim_mib,
                preserve,
                per_vm_overhead_mib,
                pool.cow_working_set_mib,
            );
            let mut popped = Vec::with_capacity(picks.len());
            let mut reclaimed = 0_u32;
            for (key, slot_mib) in picks {
                if let Some(standby) = ready.get_mut(&key).and_then(VecDeque::pop_front) {
                    popped.push(standby);
                    reclaimed = reclaimed.saturating_add(slot_mib);
                }
            }
            if !popped.is_empty() {
                self.sync_warm_pool_ready_gauge(&ready);
            }
            (popped, reclaimed)
        };
        let evicted_count = u32::try_from(victims.len()).unwrap_or(u32::MAX);
        for standby in victims {
            let uid_pool = Arc::clone(&pool.uid_pool);
            let cgroups = self.cgroup_manager();
            crate::vmm_teardown::spawn_background_teardown(async move {
                teardown_standby_resources(
                    Some(standby.child),
                    standby.engine_root,
                    standby.standby_cgroup,
                    standby.uid_slot,
                    uid_pool,
                    cgroups,
                )
                .await;
            });
        }
        if evicted_count > 0 {
            if let Some(metrics) = self
                .warm_pool_metrics
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                metrics.record_evictions(u64::from(evicted_count));
            }
            pool.refill_notify.notify_one();
        }
        crate::vmm::WarmStandbyEvictionOutcome {
            evicted_count,
            reclaimed_mib,
        }
    }

    fn notify_capacity_available(&self) {
        if let Some(pool) = self.warm_pool.as_ref() {
            pool.refill_notify.notify_one();
        }
    }

    fn set_warm_pool_paused(&self, paused: bool) {
        if let Some(pool) = self.warm_pool.as_ref() {
            pool.paused.store(paused, Ordering::Release);
            pool.refill_notify.notify_one();
        }
    }

    fn on_vm_cgroup_destroyed(&self, vm_id: &str, cgroup_destroyed: bool) {
        let removed_root = self
            .engine_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        if cgroup_destroyed && let Some((engine_root, _owner_uid)) = removed_root {
            // Destroying an already-stopped VM skips `vmm.destroy()`; reclaim
            // any residual staged volume hard links and move its `engine_root`
            // out of `<state_root>/r/` now that teardown is confirmed clean.
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&engine_root);
            if let Ok(Some(trash_dir)) =
                crate::vmm_teardown::move_engine_root_to_trash(&self.state_root, &engine_root)
            {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    drop(handle.spawn_blocking(move || {
                        // Best-effort recursive removal of already-trashed stopped VM root.
                        let _ = fs::remove_dir_all(&trash_dir);
                    }));
                } else {
                    // Best-effort synchronous removal when invoked outside a Tokio runtime.
                    let _ = fs::remove_dir_all(&trash_dir);
                }
            }
        }
        let uid_slot = self
            .standby_uid_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        if let (Some(uid_slot), Some(pool)) = (uid_slot, self.warm_pool.as_ref()) {
            if cgroup_destroyed {
                pool.uid_pool.release(uid_slot);
            } else {
                tracing::error!(
                    vm_id,
                    uid = uid_slot.uid,
                    "per-VM cgroup teardown failed for claimed warm-pool VM; quarantining standby UID slot"
                );
                pool.uid_pool.quarantine(uid_slot);
            }
        }
    }

    fn take_aborted_launch_teardown(
        &self,
        vm_id: &str,
    ) -> Vec<tokio::sync::oneshot::Receiver<crate::vmm::AbortedLaunchTeardownResult>> {
        self.aborted_launch_teardowns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id)
            .unwrap_or_default()
    }

    async fn wait_for_in_flight_warm_standby(
        &self,
        vcpus: u32,
        memory_mib: u32,
        disk_gib: u32,
        image_ref: Option<&str>,
        nested_kvm: bool,
        timeout: Duration,
    ) -> bool {
        let Some(pool) = self.warm_pool.as_ref() else {
            return false;
        };
        pool.wait_for_in_flight_standby(vcpus, memory_mib, disk_gib, image_ref, nested_kvm, timeout)
            .await
    }
}

/// Ensures `engine_root` is a non-symlink directory with mode `0o700` owned by
/// `uid:gid` without requiring `CAP_FOWNER` on `stop_vm -> start_vm` resume.
///
/// `cw-metal-worker` holds `CAP_CHOWN` but drops `CAP_FOWNER`, so calling
/// `chmod(2)` on an existing `engine_root` already owned by the tenant's
/// `uid:gid` fails with `EPERM`. Skip `chmod` when the mode is already `0o700`,
/// and temporarily `chown` back to `0:0` before `chmod` if permissions drifted.
fn ensure_engine_root_dir_permissions(
    engine_root: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), WorkerError> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::symlink_metadata(engine_root).map_err(|err| {
        WorkerError::Vmm(format!(
            "stat hosted engine root {}: {err}",
            engine_root.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(WorkerError::Vmm(format!(
            "hosted engine root {} is not a real directory",
            engine_root.display()
        )));
    }
    let current_mode = meta.mode() & 0o7777;
    let mut current_uid = meta.uid();
    let mut current_gid = meta.gid();
    if current_mode != 0o700 {
        let euid = crate::fs_guard::current_euid();
        if euid == 0 && current_uid != 0 {
            crate::fs_guard::chown_no_follow_if_root(engine_root, 0, 0).map_err(|err| {
                WorkerError::Vmm(format!(
                    "fchown hosted engine root {} to 0:0 before chmod: {err}",
                    engine_root.display()
                ))
            })?;
            current_uid = 0;
            current_gid = 0;
        }
        fs::set_permissions(engine_root, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod hosted engine root {}: {err}",
                engine_root.display()
            ))
        })?;
    }
    if current_uid != uid || current_gid != gid {
        rechown_engine_root_tree(engine_root, uid, gid)?;
    }
    Ok(())
}

/// Recursively re-owns `engine_root` and its descendants (refusing symlinks
/// fail-closed) when a stopped VM that originally claimed a warm-pool standby
/// (`w<N>`, owned by the standby's UID) resumes under `spec.uid_slot.uid`.
fn rechown_engine_root_tree(engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
    let mut stack = vec![engine_root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            WorkerError::Vmm(format!("stat hosted engine path {}: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(WorkerError::Vmm(format!(
                "refusing symlink inside hosted engine root {}",
                path.display()
            )));
        }
        // Leave sealed root-owned `0o444` shared RO hardlinks (`image.raw`,
        // `record.json`, `.erofs` layers, `memory-ranges`) owned by root so
        // warm-pool resume never transfers a shared inode to a tenant UID.
        if meta.file_type().is_file() && crate::fs_guard::is_sealed_shared_ro_file_no_follow(&path)
        {
            continue;
        }
        crate::fs_guard::chown_no_follow_if_root(&path, uid, gid).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown hosted engine path {} to {}:{}: {err}",
                path.display(),
                uid,
                gid
            ))
        })?;
        if meta.file_type().is_dir() {
            let entries = fs::read_dir(&path).map_err(|err| {
                WorkerError::Vmm(format!("read hosted engine dir {}: {err}", path.display()))
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    WorkerError::Vmm(format!(
                        "iterate hosted engine dir {}: {err}",
                        path.display()
                    ))
                })?;
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

fn upsert_oci_warm_target(
    targets: &mut VecDeque<OciWarmTarget>,
    shape: WarmPoolShape,
    image: Option<CachedOciImage>,
    nested_kvm: bool,
    now: Instant,
    max: usize,
) -> Vec<WarmPoolKey> {
    if max == 0 {
        return Vec::new();
    }
    let build_id = image.as_ref().map(|img| img.build_id.as_str());
    if let Some(pos) = targets
        .iter()
        .position(|t| t.matches(shape, build_id, nested_kvm))
    {
        targets.remove(pos);
    }
    targets.push_back(OciWarmTarget {
        shape,
        image,
        nested_kvm,
        last_used: now,
    });
    let mut evicted = Vec::new();
    while targets.len() > max {
        if let Some(old) = targets.pop_front() {
            evicted.push(old.key());
        }
    }
    evicted
}

fn drain_expired_oci_warm_targets(
    targets: &mut VecDeque<OciWarmTarget>,
    now: Instant,
    ttl: Duration,
) -> Vec<WarmPoolKey> {
    let mut expired = Vec::new();
    targets.retain(|t| {
        if now.saturating_duration_since(t.last_used) >= ttl {
            expired.push(t.key());
            false
        } else {
            true
        }
    });
    expired
}

/// Select the next deficit warm-pool shape to refill, prioritizing the lowest
/// fill ratio (`ready / target_count`) among shapes that fit within the node's
/// bounded warm-pool memory cap and available headroom. Skipping unfit shapes
/// prevents a large shape (e.g. `8c/16G`) from head-of-line blocking smaller
/// shapes (`4c/8G`, `2c/8G`, `1c/1G`), while lowest-fill-ratio selection
/// ensures larger shapes are not starved behind smaller shapes filling all of
/// their slots first (#8109 L10).
///
/// Returns `(selected_candidate, had_unadmittable_deficit)`.
fn select_next_warm_pool_refill<F>(
    targets: &[WarmPoolTarget],
    oci_targets: &VecDeque<OciWarmTarget>,
    oci_lru_max: usize,
    ready_counts: &HashMap<WarmPoolKey, usize>,
    mut can_admit: F,
) -> (Option<(WarmPoolShape, Option<CachedOciImage>, bool)>, bool)
where
    F: FnMut(u32) -> bool,
{
    let mut best: Option<(usize, usize, WarmPoolShape)> = None;
    let mut had_unadmittable_deficit = false;
    for target in targets {
        if target.count == 0 {
            continue;
        }
        let key = WarmPoolKey::default_image(target.shape);
        let current = ready_counts.get(&key).copied().unwrap_or(0);
        if current >= target.count {
            continue;
        }
        if !can_admit(target.shape.memory_mib) {
            had_unadmittable_deficit = true;
            continue;
        }
        // Compare fill ratios `current / target.count` using exact integer
        // cross-multiplication (`current * best_target < best_current * target.count`)
        // so ties preserve configured target order.
        let is_better = match best {
            None => true,
            Some((best_cur, best_target, _)) => {
                (current as u128).saturating_mul(best_target as u128)
                    < (best_cur as u128).saturating_mul(target.count as u128)
            }
        };
        if is_better {
            best = Some((current, target.count, target.shape));
        }
    }
    if let Some((_, _, shape)) = best {
        return (Some((shape, None, false)), had_unadmittable_deficit);
    }
    if oci_lru_max > 0 {
        // Default-image `nested_kvm = true` targets inherit their configured
        // shape count from `targets` so burst workloads on `nested_kvm`-enabled
        // organizations get the same warm-pool depth as `nested_kvm = false`
        // (still bounded by `can_admit`), while custom OCI targets stay at 1.
        let mut best_dyn: Option<(usize, usize, &OciWarmTarget)> = None;
        for target in oci_targets.iter().rev() {
            let desired = if target.image.is_none() && target.nested_kvm {
                targets
                    .iter()
                    .find(|t| t.shape == target.shape)
                    .map(|t| t.count)
                    .unwrap_or(1)
                    .max(1)
            } else {
                1
            };
            let key = target.key();
            let current = ready_counts.get(&key).copied().unwrap_or(0);
            if current >= desired {
                continue;
            }
            if !can_admit(target.shape.memory_mib) {
                had_unadmittable_deficit = true;
                continue;
            }
            let is_better = match best_dyn {
                None => true,
                Some((best_cur, best_desired, _)) => {
                    (current as u128).saturating_mul(best_desired as u128)
                        < (best_cur as u128).saturating_mul(desired as u128)
                }
            };
            if is_better {
                best_dyn = Some((current, desired, target));
            }
        }
        if let Some((_, _, target)) = best_dyn {
            return (
                Some((target.shape, target.image.clone(), target.nested_kvm)),
                had_unadmittable_deficit,
            );
        }
    }
    (None, had_unadmittable_deficit)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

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
        assert!(parse_warm_pool_shapes("1:65:1024:120").is_err());
        assert!(parse_warm_pool_shapes("1:1:256:120").is_err());
        assert!(parse_warm_pool_shapes("65:1:1024:120").is_err());
        assert!(parse_warm_pool_shapes("bad-format").is_err());
        // Duplicate shapes must be rejected fail-closed.
        assert!(parse_warm_pool_shapes("1:4:8192:120,2:4:8192:120").is_err());

        // Multi-shape 1c/1G, 2c/8G, 4c/8G, 8c/16G config parses cleanly.
        let multishape =
            parse_warm_pool_shapes("4:1:1024:120,2:2:8192:120,2:4:8192:120,1:8:16384:120").unwrap();
        assert_eq!(multishape.len(), 4);
        assert_eq!(multishape[3].shape.vcpus, 8);
        assert_eq!(multishape[3].shape.memory_mib, 16_384);
    }

    #[test]
    fn multishape_refill_fairly_populates_large_shapes_and_skips_unfit_under_memory_cap() {
        let s1 = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let s2 = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let s4 = WarmPoolShape {
            vcpus: 4,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let s8 = WarmPoolShape {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 120,
        };
        let targets = vec![
            WarmPoolTarget {
                count: 4,
                shape: s1,
            },
            WarmPoolTarget {
                count: 2,
                shape: s2,
            },
            WarmPoolTarget {
                count: 2,
                shape: s4,
            },
            WarmPoolTarget {
                count: 1,
                shape: s8,
            },
        ];
        let oci_targets = VecDeque::new();
        let mut ready: HashMap<WarmPoolKey, usize> = HashMap::new();

        // With 64 GiB node and 40 GiB warm-pool cap, all four shapes get at
        // least 1 standby in the first 4 refills (larger shapes are NOT
        // starved behind 1c/1G filling all 4 of its slots first).
        let active = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let budget = crate::memory_budget::WorkerMemoryBudget::new(
            65_536,
            crate::memory_budget::DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            crate::memory_budget::PER_VM_MEMORY_OVERHEAD_MIB,
            active,
        );
        let cap = crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: Some(40_960),
            max_memory_percent: None,
        };
        let mut picked = Vec::new();
        for _ in 0..4 {
            let warm_mib = ready.iter().fold(0_u32, |acc, (k, &c)| {
                let per_vm = budget.idle_standby_footprint_mib(k.shape.memory_mib);
                acc.saturating_add((c as u32).saturating_mul(per_vm))
            });
            let (next, _) =
                select_next_warm_pool_refill(&targets, &oci_targets, 0, &ready, |mem| {
                    budget.can_admit_warm_standby(mem, warm_mib, cap)
                });
            let (shape, _, _) = next.expect("shape should fit under 40 GiB cap");
            *ready.entry(WarmPoolKey::default_image(shape)).or_insert(0) += 1;
            picked.push(shape);
        }
        assert_eq!(picked, vec![s1, s2, s4, s8]);

        // On a 12 GiB node (cannot claim 8c/16G = 16,512 MiB nominal), 8c/16G
        // is skipped without head-of-line blocking 4c/8G or 1c/1G.
        let tight_budget = crate::memory_budget::WorkerMemoryBudget::new(
            12_288,
            crate::memory_budget::DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            crate::memory_budget::PER_VM_MEMORY_OVERHEAD_MIB,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        );
        let tight_cap = crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: Some(12_288),
            max_memory_percent: None,
        };
        let mut tight_ready: HashMap<WarmPoolKey, usize> = HashMap::new();
        let tight_targets = vec![
            WarmPoolTarget {
                count: 1,
                shape: s8,
            },
            WarmPoolTarget {
                count: 1,
                shape: s4,
            },
            WarmPoolTarget {
                count: 1,
                shape: s1,
            },
        ];
        let (first, had_unfit) =
            select_next_warm_pool_refill(&tight_targets, &oci_targets, 0, &tight_ready, |mem| {
                tight_budget.can_admit_warm_standby(mem, 0, tight_cap)
            });
        assert!(
            had_unfit,
            "8c/16G should be skipped as unclaimable on a 12 GiB node"
        );
        assert_eq!(first.map(|(s, _, _)| s), Some(s4));
        tight_ready.insert(WarmPoolKey::default_image(s4), 1);

        let used_after_s4 = tight_budget.idle_standby_footprint_mib(s4.memory_mib);
        let (second, _) =
            select_next_warm_pool_refill(&tight_targets, &oci_targets, 0, &tight_ready, |mem| {
                tight_budget.can_admit_warm_standby(mem, used_after_s4, tight_cap)
            });
        assert_eq!(second.map(|(s, _, _)| s), Some(s1));
    }

    #[test]
    fn golden_snapshot_state_deduplicates_in_flight_and_skips_ready() {
        let dir = tempfile::tempdir().unwrap();
        let state = GoldenSnapshotState::new(
            dir.path().join("golden"),
            dir.path().join("golden-staging"),
            220_000,
            DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES,
        );
        let shape = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let key = "a".repeat(64);
        assert!(state.enqueue_capture(shape, key.clone(), None, false));
        assert!(!state.enqueue_capture(shape, key.clone(), None, false));

        let ready_key = "b".repeat(64);
        let ready_dir = state.snapshot_dir(&ready_key);
        fs::create_dir_all(&ready_dir).unwrap();
        fs::write(ready_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        assert!(state.has_ready(&ready_key));
        assert!(!state.enqueue_capture(shape, ready_key, None, false));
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
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let key = compute_golden_snapshot_key_for_image(&config, 1, 1024, 120, None).unwrap();
        let custom_key = compute_golden_snapshot_key_for_image(
            &config,
            1,
            1024,
            120,
            Some(("docker.io/library/ubuntu:24.04", "build-1")),
        )
        .unwrap();
        assert_ne!(
            key, custom_key,
            "custom OCI image must have a distinct golden snapshot key from the baked systemd image"
        );
        let golden_dir = state_root.join("golden").join(&key);
        fs::create_dir_all(golden_dir.join("vmm")).unwrap();
        fs::create_dir_all(golden_dir.join("disks")).unwrap();
        fs::write(golden_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        fs::write(golden_dir.join("disks/state.raw"), b"empty-golden").unwrap();

        let backend = HostedGuestVmmBackend {
            state_root: state_root.clone(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool: None,
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(None),
            golden_snapshots: Some(GoldenSnapshotState::new(
                state_root.join("golden"),
                state_root.join("golden-staging"),
                220_000,
                DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES,
            )),
            dm_thin: None,
            oci_image_cache: Arc::new(OciImageCacheState::new(
                state_root.join("oci-images"),
                state_root.join("oci-images-staging"),
                230_000,
                DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
            )),
            golden_pull_vm: GoldenPullVmState::new(
                state_root.join("golden-pull-vm"),
                state_root.join("golden-pull-vm-staging"),
                GoldenPullVmConfig::disabled(),
            ),
            oci_preseed: OciPreseedState::new(OciPreseedConfig::from_lookup(|_| None)),
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: None,
        };

        // Fresh VM on empty slot gets a unique per-incarnation path under
        // `<state_root>/r/<slot>-<token>` (not bare `r/<slot>`) and allows
        // warm/golden fast paths.
        let fresh_slot = crate::uid_pool::UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        };
        let (fresh_root_a, fresh_uid, fresh_gid, allow_fresh) =
            backend.resolve_cold_boot_target("vm-fresh-a", &fresh_slot);
        let (fresh_root_b, _, _, allow_fresh_b) =
            backend.resolve_cold_boot_target("vm-fresh-b", &fresh_slot);
        assert!(allow_fresh);
        assert!(allow_fresh_b);
        assert_ne!(fresh_root_a, state_root.join("r/0"));
        assert_ne!(fresh_root_a, fresh_root_b);
        assert!(
            fresh_root_a
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("0-"))
        );
        assert_eq!((fresh_uid, fresh_gid), (200_000, 200_000));

        // Stopped VM with tracked warm-pool engine_root (`r/w7`) disables fast
        // paths and reuses its exact existing engine_root AND original standby
        // owner_uid so `state.raw`'s FileIdentity UID never changes.
        let warm_root = state_root.join("r/w7");
        backend
            .engine_roots
            .lock()
            .unwrap()
            .insert("vm-stopped-warm".to_owned(), (warm_root.clone(), 210_007));
        let resume_slot = crate::uid_pool::UidSlot {
            slot_index: 3,
            uid: 200_003,
            gid: 200_003,
        };
        let (resumed_root, resumed_uid, resumed_gid, allow_warm_resume) =
            backend.resolve_cold_boot_target("vm-stopped-warm", &resume_slot);
        assert!(!allow_warm_resume);
        assert_eq!(resumed_root, warm_root);
        assert_eq!((resumed_uid, resumed_gid), (210_007, 210_007));

        // Untracked leftover `state.raw` or `state/confidential-workspace.raw`
        // on disk for slot 2 is NEVER inherited by a fresh `vm_id`.
        let legacy_slot_root = state_root.join("r/2");
        let legacy_state_disk =
            codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(
                &legacy_slot_root,
            );
        fs::create_dir_all(legacy_state_disk.parent().unwrap()).unwrap();
        let sentinel = b"prior-tenant-state";
        fs::write(&legacy_state_disk, sentinel).unwrap();
        let legacy_conf_disk = legacy_slot_root.join("state").join(
            codewire_local_vmm::pod_runtime::metal_guest::CONFIDENTIAL_WORKSPACE_DISK_FILENAME,
        );
        fs::create_dir_all(legacy_conf_disk.parent().unwrap()).unwrap();
        fs::write(&legacy_conf_disk, b"prior-tenant-confidential").unwrap();

        let slot2 = crate::uid_pool::UidSlot {
            slot_index: 2,
            uid: 200_002,
            gid: 200_002,
        };
        let (fresh_slot2_root, _, _, allow_fresh_slot2) =
            backend.resolve_cold_boot_target("vm-fresh-tenant-b", &slot2);
        assert!(
            allow_fresh_slot2,
            "fresh vm_id must not treat untracked leftover disk on slot 2 as resumable"
        );
        assert_ne!(fresh_slot2_root, legacy_slot_root);
        assert!(
            !metal_hosted_state_disk_exists(&fresh_slot2_root),
            "fresh vm_id engine_root must never contain prior tenant state.raw"
        );
        assert!(
            !fresh_slot2_root
                .join("state")
                .join(
                    codewire_local_vmm::pod_runtime::metal_guest::CONFIDENTIAL_WORKSPACE_DISK_FILENAME
                )
                .exists(),
            "fresh vm_id engine_root must never contain prior tenant confidential workspace.raw"
        );

        // Intentional resume of a tracked stopped VM preserves its exact
        // tracked engine_root and `try_restore_golden_snapshot` refuses to
        // overwrite or delete it.
        let tracked_slot_root = state_root.join("r/2-tracked1");
        let state_disk = codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(
            &tracked_slot_root,
        );
        fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
        fs::write(&state_disk, sentinel).unwrap();
        backend.engine_roots.lock().unwrap().insert(
            "vm-stopped-slot".to_owned(),
            (tracked_slot_root.clone(), 200_002),
        );

        let (slot_resumed_root, _, _, allow_slot_resume) =
            backend.resolve_cold_boot_target("vm-stopped-slot", &slot2);
        assert!(!allow_slot_resume);
        assert_eq!(slot_resumed_root, tracked_slot_root);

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
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        assert!(
            backend
                .try_restore_golden_snapshot(
                    &spec,
                    "uid",
                    "daemon-tok",
                    "egress-tok",
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .is_none(),
            "golden snapshot restore must be skipped for a tracked stopped VM"
        );
        assert_eq!(fs::read(&state_disk).unwrap(), sentinel);
    }

    #[tokio::test]
    async fn destroy_atomically_moves_engine_root_to_trash_before_returning() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let runtime_root = dir.path().join("runtime");
        fs::create_dir_all(&runtime_root).unwrap();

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
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let backend = HostedGuestVmmBackend {
            state_root: state_root.clone(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool: None,
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(None),
            golden_snapshots: None,
            dm_thin: None,
            oci_image_cache: Arc::new(OciImageCacheState::new(
                state_root.join("oci-images"),
                state_root.join("oci-images-staging"),
                230_000,
                DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
            )),
            golden_pull_vm: GoldenPullVmState::new(
                state_root.join("golden-pull-vm"),
                state_root.join("golden-pull-vm-staging"),
                GoldenPullVmConfig::disabled(),
            ),
            oci_preseed: OciPreseedState::new(OciPreseedConfig::from_lookup(|_| None)),
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: None,
        };

        let slot = crate::uid_pool::UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        };
        let (tenant_a_root, _, _, _) = backend.resolve_cold_boot_target("vm-tenant-a", &slot);
        let state_disk = codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(
            &tenant_a_root,
        );
        fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
        fs::write(&state_disk, b"tenant-a-secret-disk").unwrap();
        let conf_disk = tenant_a_root.join("state").join(
            codewire_local_vmm::pod_runtime::metal_guest::CONFIDENTIAL_WORKSPACE_DISK_FILENAME,
        );
        fs::create_dir_all(conf_disk.parent().unwrap()).unwrap();
        fs::write(&conf_disk, b"tenant-a-secret-conf").unwrap();

        backend
            .engine_roots
            .lock()
            .unwrap()
            .insert("vm-tenant-a".to_owned(), (tenant_a_root.clone(), slot.uid));

        let handle = VmmHandle {
            pid: 999_999,
            api_socket: dir.path().join("nonexistent-ch.sock"),
        };
        backend.destroy("vm-tenant-a", &handle).await.unwrap();

        // Immediately upon return (without waiting for background deletion),
        // tenant A's engine_root must already be gone from `<state_root>/r/`.
        assert!(
            !tenant_a_root.exists(),
            "destroy must atomically rename engine_root out of r/ before returning"
        );
        assert!(
            !backend
                .engine_roots
                .lock()
                .unwrap()
                .contains_key("vm-tenant-a"),
            "engine_roots entry must be removed by destroy"
        );

        // Immediate reuse of slot 0 by tenant B gets a fresh, empty engine_root.
        let (tenant_b_root, _, _, allow_fast_paths) =
            backend.resolve_cold_boot_target("vm-tenant-b", &slot);
        assert!(allow_fast_paths);
        assert_ne!(tenant_b_root, tenant_a_root);
        assert!(!metal_hosted_state_disk_exists(&tenant_b_root));
        assert!(
            !tenant_b_root
                .join("state")
                .join(
                    codewire_local_vmm::pod_runtime::metal_guest::CONFIDENTIAL_WORKSPACE_DISK_FILENAME
                )
                .exists()
        );
    }

    #[tokio::test]
    async fn stop_and_existing_engine_root_launch_unlink_staged_volumes_and_allow_reattach() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let volumes_dir = state_root.join("volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        let backend = HostedGuestVmmBackend::new_for_test(&state_root);

        let slot = crate::uid_pool::UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        };
        let (engine_root, _, _, _) = backend.resolve_cold_boot_target("vm-stop-vol", &slot);
        let state_disk = codewire_local_vmm::pod_runtime::metal_guest::metal_hosted_state_disk_path(
            &engine_root,
        );
        fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
        fs::write(&state_disk, b"persisted-vm-state").unwrap();
        backend
            .engine_roots
            .lock()
            .unwrap()
            .insert("vm-stop-vol".to_owned(), (engine_root.clone(), slot.uid));

        let canonical_vol = volumes_dir.join("vol-stop-test.raw");
        fs::write(&canonical_vol, b"persistent-volume-data").unwrap();
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 1);

        let vol = crate::vmm::VmmExtraVolume {
            volume_id: "vol-stop-test".to_owned(),
            host_path: canonical_vol.clone(),
            serial: "vol-stop-test".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            direct_io: false,
        };

        // Stage the volume as warm-attach does: st_nlink becomes 2 and
        // `chown_no_follow_if_root` refuses the hard-linked canonical file.
        crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(
            &engine_root,
            slot.uid,
            slot.gid,
        )
        .unwrap();
        let staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &engine_root,
            slot.uid,
            slot.gid,
        )
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(staged[0].path.exists());
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 2);
        let err = crate::fs_guard::chown_no_follow_if_root(&canonical_vol, slot.uid, slot.gid)
            .expect_err("chown_no_follow_if_root must reject canonical volume while nlink == 2");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // 1. `stop()` must preserve `engine_root` and `state.raw`, unlink the
        //    staged hard link, drop canonical `st_nlink` back to 1, and allow
        //    subsequent `chown_no_follow_if_root` + re-attach to succeed.
        let handle = VmmHandle {
            pid: 999_999,
            api_socket: dir.path().join("nonexistent-ch.sock"),
        };
        backend.stop("vm-stop-vol", &handle).await.unwrap();

        assert!(
            !staged[0].path.exists(),
            "stop() must unlink staged hard link inside <engine_root>/volumes"
        );
        assert_eq!(
            fs::symlink_metadata(&canonical_vol).unwrap().nlink(),
            1,
            "canonical volume st_nlink must return to 1 after stop()"
        );
        assert_eq!(fs::read(&canonical_vol).unwrap(), b"persistent-volume-data");
        assert_eq!(fs::read(&state_disk).unwrap(), b"persisted-vm-state");
        assert!(
            backend
                .engine_roots
                .lock()
                .unwrap()
                .contains_key("vm-stop-vol"),
            "stop() must preserve engine_roots entry for subsequent restart"
        );
        crate::fs_guard::chown_no_follow_if_root(&canonical_vol, slot.uid, slot.gid)
            .expect("chown_no_follow_if_root must succeed once stop() drops st_nlink to 1");

        // Re-attaching the volume into a second VM's engine_root succeeds.
        let other_engine_root = state_root.join("r/1-reattach");
        fs::create_dir_all(&other_engine_root).unwrap();
        crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(
            &other_engine_root,
            200_001,
            200_001,
        )
        .unwrap();
        let reattached = crate::hosted_guest_volumes::stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &other_engine_root,
            200_001,
            200_001,
        )
        .expect("re-attaching volume after stop() must succeed");
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 2);
        crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&other_engine_root);
        assert!(!reattached[0].path.exists());
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 1);

        // 2. Defensively on restart into an existing `engine_root`, `launch()`
        //    must unlink any residual staged hard link left behind by an
        //    unclean exit so canonical `st_nlink` returns to 1 and re-attach
        //    succeeds.
        let residual_staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &engine_root,
            slot.uid,
            slot.gid,
        )
        .unwrap();
        assert!(residual_staged[0].path.exists());
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 2);

        let vm_state_dir = dir.path().join("vm-stop-vol-state");
        fs::create_dir_all(vm_state_dir.join("credentials")).unwrap();
        fs::write(vm_state_dir.join("credentials/daemon.token"), "daemon-tok").unwrap();
        fs::write(vm_state_dir.join("credentials/egress.token"), "egress-tok").unwrap();
        fs::write(vm_state_dir.join("claim.uid"), "claim-uid-stop").unwrap();

        let restart_spec = VmmLaunchSpec {
            vm_id: "vm-stop-vol".to_owned(),
            vm_state_dir,
            resources: crate::types::VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            uid_slot: slot,
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            disk_path: PathBuf::from("/opt/codewire/rootfs"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: vec![vol.clone()],
            vmm_backend: Default::default(),
        };
        // Launch proceeds past `resolve_cold_boot_target` (defensively cleaning
        // `<engine_root>/volumes`) before failing to spawn the nonexistent test
        // supervisor binary.
        let _ = backend.launch(&restart_spec).await;

        assert!(
            !residual_staged[0].path.exists(),
            "launch() into an existing engine_root must defensively unlink residual staged hard links"
        );
        assert_eq!(
            fs::symlink_metadata(&canonical_vol).unwrap().nlink(),
            1,
            "canonical volume st_nlink must return to 1 on restart into existing engine_root"
        );
        crate::fs_guard::chown_no_follow_if_root(&canonical_vol, slot.uid, slot.gid)
            .expect("chown_no_follow_if_root must succeed after defensive launch() cleanup");
        let reattached_after_restart = crate::hosted_guest_volumes::stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &other_engine_root,
            200_001,
            200_001,
        )
        .expect("re-attach after defensive launch() cleanup must succeed");
        crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&other_engine_root);
        assert!(!reattached_after_restart[0].path.exists());
        assert_eq!(fs::symlink_metadata(&canonical_vol).unwrap().nlink(), 1);
    }

    #[test]
    fn seal_oci_cache_dir_rejects_symlinks_extra_files_and_mismatched_refs_and_seals_modes() {
        let dir = tempfile::tempdir().unwrap();
        let valid_record = serde_json::json!({
            "format_version": 1,
            "build_id": "0123456789abcdef0123456789abcdef",
            "image_reference": "docker.io/library/ubuntu:24.04",
            "disk_bytes": 4096,
        });
        let valid_record_bytes = serde_json::to_vec(&valid_record).unwrap();

        // 1. Reject symlink image.raw.
        let sym_img_dir = dir.path().join("sym-img");
        fs::create_dir_all(&sym_img_dir).unwrap();
        let target = dir.path().join("outside.raw");
        fs::write(&target, b"evil").unwrap();
        symlink(&target, sym_img_dir.join("image.raw")).unwrap();
        fs::write(sym_img_dir.join("record.json"), &valid_record_bytes).unwrap();
        assert!(
            seal_oci_cache_dir_for_publish(&sym_img_dir, "docker.io/library/ubuntu:24.04", None)
                .is_err()
        );

        // 2. Reject unexpected extra entry.
        let extra_dir = dir.path().join("extra");
        fs::create_dir_all(&extra_dir).unwrap();
        fs::write(extra_dir.join("image.raw"), b"disk").unwrap();
        fs::write(extra_dir.join("record.json"), &valid_record_bytes).unwrap();
        fs::write(extra_dir.join("poison"), b"x").unwrap();
        assert!(
            seal_oci_cache_dir_for_publish(&extra_dir, "docker.io/library/ubuntu:24.04", None)
                .is_err()
        );

        // 3. Reject mismatched image_reference.
        let mismatch_dir = dir.path().join("mismatch");
        fs::create_dir_all(&mismatch_dir).unwrap();
        fs::write(mismatch_dir.join("image.raw"), b"disk").unwrap();
        fs::write(mismatch_dir.join("record.json"), &valid_record_bytes).unwrap();
        assert!(
            seal_oci_cache_dir_for_publish(&mismatch_dir, "docker.io/library/alpine:3.20", None)
                .is_err()
        );

        // 4. Valid directory is verified and sealed to 0500 dir / 0400 files.
        let ok_dir = dir.path().join("ok");
        fs::create_dir_all(&ok_dir).unwrap();
        fs::write(ok_dir.join("image.raw"), b"disk").unwrap();
        fs::write(ok_dir.join("record.json"), &valid_record_bytes).unwrap();
        let record = seal_oci_cache_dir_for_publish(&ok_dir, "ubuntu:24.04", None)
            .expect("short Docker Hub library ref seals cleanly against canonical record");
        assert_eq!(record.build_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(
            fs::symlink_metadata(&ok_dir).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(
            fs::symlink_metadata(ok_dir.join("image.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        assert_eq!(
            fs::symlink_metadata(ok_dir.join("record.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        // Restore write bit so tempdir cleanup succeeds as non-root.
        let _ = fs::set_permissions(&ok_dir, fs::Permissions::from_mode(0o700));
    }

    #[test]
    fn seal_oci_cache_dir_validates_record_schema_and_enforces_erofs_policy() {
        let dir = tempfile::tempdir().unwrap();
        let make_staging = |name: &str, record_json: serde_json::Value| {
            let d = dir.path().join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("image.raw"), vec![0_u8; 4096]).unwrap();
            fs::write(
                d.join("record.json"),
                serde_json::to_vec(&record_json).unwrap(),
            )
            .unwrap();
            d
        };

        // 1. Unaligned disk_bytes rejected by `record.validate()`.
        let unaligned_dir = make_staging(
            "unaligned",
            serde_json::json!({
                "format_version": 1,
                "build_id": "0123456789abcdef0123456789abcdef",
                "image_reference": "docker.io/library/ubuntu:24.04",
                "disk_bytes": 1024,
            }),
        );
        assert!(
            seal_oci_cache_dir_for_publish_inner(
                &unaligned_dir,
                "docker.io/library/ubuntu:24.04",
                None,
                &ErofsPromotionPolicy::DenyUntrusted,
            )
            .is_err()
        );
        let _ = fs::set_permissions(&unaligned_dir, fs::Permissions::from_mode(0o700));

        // 2. Invalid build_id rejected by `record.validate()`.
        let bad_build_dir = make_staging(
            "bad-build",
            serde_json::json!({
                "format_version": 1,
                "build_id": "not-a-valid-32-hex-build-id",
                "image_reference": "docker.io/library/ubuntu:24.04",
                "disk_bytes": 4096,
            }),
        );
        assert!(
            seal_oci_cache_dir_for_publish_inner(
                &bad_build_dir,
                "docker.io/library/ubuntu:24.04",
                None,
                &ErofsPromotionPolicy::DenyUntrusted,
            )
            .is_err()
        );
        let _ = fs::set_permissions(&bad_build_dir, fs::Permissions::from_mode(0o700));

        // 3. Non-empty `erofs_layers` under DenyUntrusted must fail closed.
        let layer_a = "a".repeat(64);
        let layer_unplanned = "b".repeat(64);
        let deny_dir = make_staging(
            "deny-erofs",
            serde_json::json!({
                "format_version": 1,
                "build_id": "0123456789abcdef0123456789abcdef",
                "image_reference": "docker.io/library/ubuntu:24.04",
                "disk_bytes": 4096,
                "erofs_layers": [layer_a],
            }),
        );
        assert!(
            seal_oci_cache_dir_for_publish_inner(
                &deny_dir,
                "docker.io/library/ubuntu:24.04",
                None,
                &ErofsPromotionPolicy::DenyUntrusted,
            )
            .is_err()
        );
        let _ = fs::set_permissions(&deny_dir, fs::Permissions::from_mode(0o700));

        // 4. Unplanned layer in `record.erofs_layers` under AllowPlanned must fail closed.
        let unplanned_dir = make_staging(
            "unplanned-erofs",
            serde_json::json!({
                "format_version": 1,
                "build_id": "0123456789abcdef0123456789abcdef",
                "image_reference": "docker.io/library/ubuntu:24.04",
                "disk_bytes": 4096,
                "erofs_layers": [layer_a, layer_unplanned],
            }),
        );
        let allow_only_a =
            ErofsPromotionPolicy::AllowPlanned(std::collections::BTreeSet::from([layer_a.clone()]));
        assert!(
            seal_oci_cache_dir_for_publish_inner(
                &unplanned_dir,
                "docker.io/library/ubuntu:24.04",
                None,
                &allow_only_a,
            )
            .is_err()
        );
        let _ = fs::set_permissions(&unplanned_dir, fs::Permissions::from_mode(0o700));

        // 5. Planned layer under AllowPlanned seals cleanly.
        let planned_dir = make_staging(
            "planned-erofs",
            serde_json::json!({
                "format_version": 1,
                "build_id": "0123456789abcdef0123456789abcdef",
                "image_reference": "docker.io/library/ubuntu:24.04",
                "disk_bytes": 4096,
                "erofs_layers": [layer_a],
            }),
        );
        let sealed = seal_oci_cache_dir_for_publish_inner(
            &planned_dir,
            "docker.io/library/ubuntu:24.04",
            None,
            &allow_only_a,
        )
        .expect("planned EROFS layer under AllowPlanned must seal cleanly");
        assert_eq!(sealed.erofs_layers, vec![layer_a]);
        let _ = fs::set_permissions(&planned_dir, fs::Permissions::from_mode(0o700));
    }

    #[test]
    fn seal_golden_snapshot_dir_rejects_symlinks_hardlinks_extra_entries_and_seals_modes() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, b"outside").unwrap();

        // 1. Rejects symlink inside vmm/.
        let sym_dir = dir.path().join("golden-sym");
        fs::create_dir_all(sym_dir.join("vmm")).unwrap();
        fs::create_dir_all(sym_dir.join("disks")).unwrap();
        fs::write(sym_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        symlink(&outside, sym_dir.join("vmm/memory-ranges")).unwrap();
        assert!(seal_golden_snapshot_dir_for_publish(&sym_dir, None).is_err());

        // 2. Rejects hardlink (`nlink > 1`).
        let hl_dir = dir.path().join("golden-hl");
        fs::create_dir_all(hl_dir.join("vmm")).unwrap();
        fs::create_dir_all(hl_dir.join("disks")).unwrap();
        fs::write(hl_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        fs::hard_link(&outside, hl_dir.join("disks/state.raw")).unwrap();
        assert!(seal_golden_snapshot_dir_for_publish(&hl_dir, None).is_err());

        // 3. Rejects unexpected top-level entry.
        let extra_dir = dir.path().join("golden-extra");
        fs::create_dir_all(extra_dir.join("vmm")).unwrap();
        fs::create_dir_all(extra_dir.join("disks")).unwrap();
        fs::write(extra_dir.join(GOLDEN_MANIFEST_FILE), b"{}").unwrap();
        fs::write(extra_dir.join("poison"), b"x").unwrap();
        assert!(seal_golden_snapshot_dir_for_publish(&extra_dir, None).is_err());

        // 4. Valid bundle verifies SHA-256 at seal time and seals dirs to 0500 and files to 0400.
        let ok_dir = dir.path().join("golden-ok");
        fs::create_dir_all(ok_dir.join("vmm")).unwrap();
        fs::create_dir_all(ok_dir.join("disks")).unwrap();
        let config_bytes = b"{}";
        let state_bytes = b"{\"vcpus\":1}";
        let memory_bytes = vec![0x5a_u8; 4096];
        let manifest = codewire_local_vmm::pod_runtime::metal_guest::GoldenSnapshotManifest {
            schema_version:
                codewire_local_vmm::pod_runtime::metal_guest::GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: format!("{:x}", sha2::Sha256::digest(config_bytes)),
            state_sha256: format!("{:x}", sha2::Sha256::digest(state_bytes)),
            memory_bytes: u64::try_from(memory_bytes.len()).unwrap(),
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: None,
            dm_thin_backed: false,
            state_bytes: Some(u64::try_from(state_bytes.len()).unwrap()),
        };
        fs::write(
            ok_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(ok_dir.join("vmm/config.json"), config_bytes).unwrap();
        fs::write(ok_dir.join("vmm/state.json"), state_bytes).unwrap();
        fs::write(ok_dir.join("vmm/memory-ranges"), &memory_bytes).unwrap();
        fs::write(ok_dir.join("disks/state.raw"), b"disk").unwrap();
        seal_golden_snapshot_dir_for_publish(&ok_dir, None).unwrap();
        assert_eq!(
            fs::symlink_metadata(&ok_dir).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(
            fs::symlink_metadata(ok_dir.join("vmm/config.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(
            fs::symlink_metadata(ok_dir.join("vmm/memory-ranges"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        // 5. Rejects tampered `state.json` at seal time.
        let bad_dir = dir.path().join("golden-bad-state");
        fs::create_dir_all(bad_dir.join("vmm")).unwrap();
        fs::create_dir_all(bad_dir.join("disks")).unwrap();
        fs::write(
            bad_dir.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(bad_dir.join("vmm/config.json"), config_bytes).unwrap();
        fs::write(bad_dir.join("vmm/state.json"), b"{\"vcpus\":9}").unwrap();
        fs::write(bad_dir.join("vmm/memory-ranges"), &memory_bytes).unwrap();
        fs::write(bad_dir.join("disks/state.raw"), b"disk").unwrap();
        assert!(seal_golden_snapshot_dir_for_publish(&bad_dir, None).is_err());
        let _ = fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(bad_dir.join("vmm"), fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(bad_dir.join("disks"), fs::Permissions::from_mode(0o700));

        let _ = fs::set_permissions(&ok_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(ok_dir.join("vmm"), fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(ok_dir.join("disks"), fs::Permissions::from_mode(0o700));
    }

    #[tokio::test]
    async fn cancelled_oci_pull_clears_in_flight_and_staging_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/p0");
        let tmp_dir = dir.path().join("staging/.tmp-abc");
        fs::create_dir_all(&engine_root).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();

        let in_flight: Mutex<HashMap<String, Arc<Notify>>> = Mutex::new(HashMap::new());
        let notify = Arc::new(Notify::new());
        in_flight
            .lock()
            .unwrap()
            .insert("img-key".to_owned(), Arc::clone(&notify));

        let notified = notify.notified();
        {
            let _in_flight_guard = InFlightOciPullGuard {
                in_flight: &in_flight,
                key: "img-key".to_owned(),
            };
            let _cleanup_guard = OciPullCleanupGuard {
                engine_root: Some(engine_root.clone()),
                tmp_dir: Some(tmp_dir.clone()),
                helper_cgroup: None,
            };
            // Drop both guards without completing to simulate async cancellation.
        }

        // Waiters must be woken immediately and key must be removed.
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("waiter must be woken when in-flight pull is cancelled");
        assert!(in_flight.lock().unwrap().is_empty());
        assert!(!engine_root.exists());
        assert!(!tmp_dir.exists());
    }

    #[test]
    fn verify_supervisor_socket_path_allows_private_uid_socket_root_and_rejects_escape() {
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/0");
        let uid = crate::fs_guard::current_euid();
        let uid_socket_root = dir.path().join(format!("cw-{uid}"));
        let sock_dir = uid_socket_root.join("abcd1234/vms/vm1/api");
        fs::create_dir_all(&engine_root).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&uid_socket_root, fs::Permissions::from_mode(0o700)).unwrap();
        let sock = sock_dir.join("api.sock");
        fs::write(&sock, b"").unwrap();

        // Private per-UID socket root passes and returns `uid_socket_root` as
        // the confined root so `server::open_hybrid_vsock` validates cleanly.
        let (root, checked) =
            verify_supervisor_socket_path(&engine_root, &uid_socket_root, uid, &sock).unwrap();
        assert_eq!(root, uid_socket_root);
        assert_eq!(checked, sock);
        assert_eq!(
            crate::fs_guard::verify_path_within_root_no_symlinks(&root, &checked).unwrap(),
            sock
        );

        // Socket directly inside `engine_root` returns `engine_root`.
        let engine_sock = engine_root.join("vsock.sock");
        fs::write(&engine_sock, b"").unwrap();
        let (eroot, echecked) =
            verify_supervisor_socket_path(&engine_root, &uid_socket_root, uid, &engine_sock)
                .unwrap();
        assert_eq!(eroot, engine_root);
        assert_eq!(echecked, engine_sock);

        // Wrong expected UID fails closed.
        assert!(
            verify_supervisor_socket_path(
                &engine_root,
                &uid_socket_root,
                uid.wrapping_add(1),
                &sock
            )
            .is_err()
        );

        // World-writable / non-private per-UID socket root fails closed.
        fs::set_permissions(&uid_socket_root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_supervisor_socket_path(&engine_root, &uid_socket_root, uid, &sock).is_err());
        fs::set_permissions(&uid_socket_root, fs::Permissions::from_mode(0o700)).unwrap();

        // Unrelated path outside both roots fails closed.
        let outside = dir.path().join("other/api.sock");
        fs::create_dir_all(outside.parent().unwrap()).unwrap();
        fs::write(&outside, b"").unwrap();
        assert!(
            verify_supervisor_socket_path(&engine_root, &uid_socket_root, uid, &outside).is_err()
        );
    }

    #[test]
    fn validate_supervisor_ready_skips_local_pid_check_for_holder_backed_vms() {
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/14");
        fs::create_dir_all(&engine_root).unwrap();
        let api_sock = engine_root.join("ch.sock");
        let vsock_sock = engine_root.join("vsock.sock");
        fs::write(&api_sock, b"").unwrap();
        fs::write(&vsock_sock, b"").unwrap();

        let uid = crate::fs_guard::current_euid();
        let uid_socket_base = dir.path();
        // A PID from a separate holder PID namespace does not exist in local /proc.
        let nonexistent_pid = u32::MAX;
        assert!(
            validate_supervisor_ready(
                &engine_root,
                uid_socket_base,
                uid,
                nonexistent_pid,
                &api_sock,
                &vsock_sock,
                true,
            )
            .is_err()
        );
        let (checked_api, checked_vsock, _) = validate_supervisor_ready(
            &engine_root,
            uid_socket_base,
            uid,
            nonexistent_pid,
            &api_sock,
            &vsock_sock,
            false,
        )
        .expect("holder-backed supervisor skips local /proc PID check while validating sockets");
        assert_eq!(checked_api, api_sock);
        assert_eq!(checked_vsock, vsock_sock);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn holder_shared_uid_socket_root_agrees_with_pod_runtime_and_rejects_tmp() {
        // 1. Holder bridge and launcher env resolve the exact shared base
        //    `<holder_socket_dir>/s` (identical on Dev, fra-12, fra-34).
        let prod_holder_sock = Path::new("/var/lib/cw-metal-holder/holder.sock");
        let prod_base = crate::holder_client::holder_uid_socket_base_dir(prod_holder_sock)
            .expect("holder socket parent");
        assert_eq!(prod_base, PathBuf::from("/var/lib/cw-metal-holder/s"));

        let env = crate::hosted_guest_launcher::build_holder_supervisor_env(prod_holder_sock);
        assert!(env.iter().any(|(k, v)| {
            k == codewire_local_vmm::socket_dir::SOCKET_BASE_DIR_ENV
                && v == "/var/lib/cw-metal-holder/s"
        }));
        assert!(
            env.iter()
                .all(|(_, v)| !v.starts_with("/tmp/") && v != "/tmp"),
            "holder supervisor env must not reference pod-private /tmp: {env:?}"
        );

        // 2. Real directory agreement: create `<holder_dir>/s`, prepare a
        //    per-UID socket root inside it just like `codewire-pod-runtime`,
        //    and verify `validate_supervisor_ready` accepts it and rejects `/tmp`.
        let dir = tempfile::tempdir().unwrap();
        let holder_sock = dir.path().join("holder.sock");
        let shared_base = crate::holder_client::holder_uid_socket_base_dir(&holder_sock).unwrap();
        crate::hosted_guest_launcher::ensure_shared_uid_socket_base_dir(&shared_base).unwrap();

        let engine_root = dir.path().join("r/0");
        fs::create_dir_all(&engine_root).unwrap();
        let uid = crate::fs_guard::current_euid();
        let uid_root = shared_base.join(format!("cw-{uid}"));
        let vm_sock_dir = uid_root.join("0123456789abcdef/v/5ead00010000");
        fs::create_dir_all(vm_sock_dir.join("api")).unwrap();
        fs::create_dir_all(vm_sock_dir.join("vsock")).unwrap();
        fs::set_permissions(&uid_root, fs::Permissions::from_mode(0o700)).unwrap();

        let api_sock = vm_sock_dir.join("api/api.sock");
        let vsock_sock = vm_sock_dir.join("vsock/vsock.sock");
        fs::write(&api_sock, b"").unwrap();
        fs::write(&vsock_sock, b"").unwrap();

        let (checked_api, checked_vsock, vsock_root) = validate_supervisor_ready(
            &engine_root,
            &shared_base,
            uid,
            u32::MAX,
            &api_sock,
            &vsock_sock,
            false,
        )
        .expect("holder shared uid_socket_root must validate cleanly");
        assert_eq!(checked_api, api_sock);
        assert_eq!(checked_vsock, vsock_sock);
        assert_eq!(vsock_root, uid_root);

        // A socket path under `/tmp/cw-<uid>` must be rejected when validating
        // against the holder shared socket base.
        let tmp_api = PathBuf::from(format!(
            "/tmp/cw-{uid}/0123456789abcdef/vms/5ead0001-0000-4000-8000-000000000001/api/api.sock"
        ));
        let tmp_vsock = PathBuf::from(format!(
            "/tmp/cw-{uid}/0123456789abcdef/vms/5ead0001-0000-4000-8000-000000000001/vsock/vsock.sock"
        ));
        assert!(
            validate_supervisor_ready(
                &engine_root,
                &shared_base,
                uid,
                u32::MAX,
                &tmp_api,
                &tmp_vsock,
                false,
            )
            .is_err(),
            "holder-mode validation must reject pod-private /tmp sockets"
        );

        // Symlink at `<holder_dir>/s` fails closed.
        let sym_dir = tempfile::tempdir().unwrap();
        let target = sym_dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let sym_base = sym_dir.path().join("s");
        std::os::unix::fs::symlink(&target, &sym_base).unwrap();
        assert!(
            crate::hosted_guest_launcher::ensure_shared_uid_socket_base_dir(&sym_base).is_err(),
            "symlink at shared holder socket base must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capture_restore_holder_uid_socket_cleanup_and_memory_high_headroom() {
        use std::os::unix::net::UnixListener;

        // 1. Holder cgroup limits for an 8192 MiB capture_restore VM must keep
        //    `memory.high` strictly above the 8192 MiB guest RAM so a
        //    `memory_restore_mode=copy` restore is never throttled past
        //    `START_TIMEOUT`.
        let memory_mib = 8_192_u32;
        let guest_bytes = u64::from(memory_mib) * 1024 * 1024;
        let cgroup_limits = codewire_metal_holder::protocol::CgroupLimits {
            cpu_quota_us: 2 * crate::cgroup::DEFAULT_CPU_PERIOD_US,
            cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(memory_mib),
            memory_high_bytes: Some(crate::cgroup::cgroup_memory_high_bytes(memory_mib)),
            pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
            io_weight: None,
        };
        cgroup_limits
            .validate()
            .expect("valid holder cgroup limits");
        let effective_high = cgroup_limits.effective_memory_high_bytes();
        assert!(
            effective_high > guest_bytes && effective_high < cgroup_limits.memory_max_bytes,
            "holder memory.high ({effective_high}) must sit in ({guest_bytes}, {})",
            cgroup_limits.memory_max_bytes
        );

        // 2. If a prior capture_restore launch aborts after Cloud Hypervisor
        //    binds `api.sock` under `umask(0o077)` (`0o700`) and before
        //    `set_socket_private` normalizes it to `0o600`, clearing stale
        //    runtime endpoints under the per-UID socket root must succeed
        //    without `PathError::UnsafeSocket`, and a fresh normalized socket
        //    must pass `validate_supervisor_ready`.
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/0");
        fs::create_dir_all(&engine_root).unwrap();
        fs::set_permissions(&engine_root, fs::Permissions::from_mode(0o700)).unwrap();

        let state_root = codewire_local_vmm::socket_dir::PrivateRoot::open(&engine_root).unwrap();
        let vm_paths = codewire_local_vmm::state::VmPaths::create(
            &state_root,
            uuid::Uuid::from_u128(0x5ead_0001_0000_4000_8000_0000_0000_0001),
        )
        .unwrap();

        let stale_api = UnixListener::bind(&vm_paths.api_socket).unwrap();
        fs::set_permissions(&vm_paths.api_socket, fs::Permissions::from_mode(0o700)).unwrap();
        vm_paths
            .clear_stale_runtime_endpoints()
            .expect("0o700 api.sock left by umask(0o077) VMM must clear cleanly");
        assert!(!vm_paths.api_socket.exists());
        drop(stale_api);
    }

    #[test]
    fn ensure_engine_root_dir_permissions_is_idempotent_and_rejects_symlinks() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/14");
        fs::create_dir_all(&engine_root).unwrap();
        fs::set_permissions(&engine_root, fs::Permissions::from_mode(0o755)).unwrap();

        let uid = crate::fs_guard::current_euid();
        let gid = fs::symlink_metadata(&engine_root).unwrap().gid();

        // First call tightens 0755 -> 0700.
        ensure_engine_root_dir_permissions(&engine_root, uid, gid).unwrap();
        assert_eq!(
            fs::symlink_metadata(&engine_root).unwrap().mode() & 0o7777,
            0o700
        );

        // Repeat call (stop_vm -> start_vm resume) succeeds idempotently.
        ensure_engine_root_dir_permissions(&engine_root, uid, gid).unwrap();
        assert_eq!(
            fs::symlink_metadata(&engine_root).unwrap().mode() & 0o7777,
            0o700
        );

        // Symlink at engine_root is refused fail-closed.
        let link = dir.path().join("r/link");
        std::os::unix::fs::symlink(&engine_root, &link).unwrap();
        assert!(ensure_engine_root_dir_permissions(&link, uid, gid).is_err());
    }

    #[test]
    fn rechown_engine_root_tree_traverses_nested_dirs_and_rejects_symlinks() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let engine_root = dir.path().join("r/w0");
        let run_dir = engine_root.join("run");
        let custom_dir = engine_root.join("image-disks/custom");
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(&custom_dir).unwrap();
        fs::write(run_dir.join("marker"), b"ok").unwrap();

        // Hardlinked sealed 0o444 RO image.raw must be skipped (never chowned
        // and never rejected for nlink > 1).
        let shared_cache = dir.path().join("shared-image.raw");
        fs::write(&shared_cache, b"ro-image").unwrap();
        fs::set_permissions(&shared_cache, fs::Permissions::from_mode(0o444)).unwrap();
        let staged_image = custom_dir.join("image.raw");
        fs::hard_link(&shared_cache, &staged_image).unwrap();

        let uid = crate::fs_guard::current_euid();
        let gid = fs::symlink_metadata(&engine_root).unwrap().gid();
        rechown_engine_root_tree(&engine_root, uid, gid).unwrap();
        assert_eq!(
            fs::symlink_metadata(&staged_image).unwrap().mode() & 0o7777,
            0o444
        );
        assert_eq!(fs::symlink_metadata(&staged_image).unwrap().nlink(), 2);

        // Hardlinked writable file (0o600, nlink == 2) must still fail closed.
        let writable_src = dir.path().join("writable-src");
        fs::write(&writable_src, b"rw").unwrap();
        fs::set_permissions(&writable_src, fs::Permissions::from_mode(0o600)).unwrap();
        let writable_link = run_dir.join("writable-link");
        fs::hard_link(&writable_src, &writable_link).unwrap();
        assert!(rechown_engine_root_tree(&engine_root, uid, gid).is_err());
        fs::remove_file(&writable_link).unwrap();

        // Symlink nested inside engine_root fails closed.
        std::os::unix::fs::symlink("/etc/passwd", run_dir.join("escape")).unwrap();
        assert!(rechown_engine_root_tree(&engine_root, uid, gid).is_err());
    }

    #[test]
    fn oci_warm_target_lru_evicts_oldest_and_expires_idle_targets() {
        let shape = WarmPoolShape {
            vcpus: 8,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let img = |id: &str| CachedOciImage {
            cache_dir: PathBuf::from(format!("/tmp/oci/{id}")),
            image_ref: format!("docker.io/library/{id}:latest"),
            build_id: id.to_owned(),
            erofs_layer_disks: Vec::new(),
        };
        let mut targets = VecDeque::new();
        let t0 = Instant::now();

        assert!(
            upsert_oci_warm_target(&mut targets, shape, Some(img("ubuntu")), false, t0, 1)
                .is_empty()
        );
        assert_eq!(targets.len(), 1);

        // Inserting a second image with max=1 evicts the first.
        let evicted = upsert_oci_warm_target(
            &mut targets,
            shape,
            Some(img("alpine")),
            false,
            t0 + Duration::from_secs(5),
            1,
        );
        assert_eq!(evicted, vec![WarmPoolKey::oci(shape, "ubuntu")]);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].image.as_ref().unwrap().build_id, "alpine");

        // Re-touching the same image refreshes last_used with zero eviction.
        assert!(
            upsert_oci_warm_target(
                &mut targets,
                shape,
                Some(img("alpine")),
                false,
                t0 + Duration::from_secs(10),
                1
            )
            .is_empty()
        );
        assert_eq!(targets.len(), 1);

        // Expiring past TTL drains the target and returns its key.
        assert!(
            drain_expired_oci_warm_targets(
                &mut targets,
                t0 + Duration::from_secs(100),
                Duration::from_secs(300)
            )
            .is_empty()
        );
        let expired = drain_expired_oci_warm_targets(
            &mut targets,
            t0 + Duration::from_secs(311),
            Duration::from_secs(300),
        );
        assert_eq!(expired, vec![WarmPoolKey::oci(shape, "alpine")]);
        assert!(targets.is_empty());

        // nested_kvm = true default-image targets are tracked and refilled under
        // a strictly disjoint key from nested_kvm = false default-image targets,
        // and inherit the configured shape count for burst concurrency while
        // custom OCI targets remain capped at 1.
        assert!(upsert_oci_warm_target(&mut targets, shape, None, true, t0, 2).is_empty());
        assert!(
            upsert_oci_warm_target(&mut targets, shape, Some(img("ubuntu")), true, t0, 2)
                .is_empty()
        );
        let mut ready: HashMap<WarmPoolKey, usize> = HashMap::new();
        ready.insert(WarmPoolKey::default_image(shape), 5);
        let static_targets = vec![WarmPoolTarget { count: 5, shape }];

        // Once 1 custom OCI standby and 1 nested_kvm default standby exist,
        // the custom OCI target is satisfied (cap 1) while the nested_kvm
        // default-image target continues refilling up to configured count 5.
        ready.insert(
            WarmPoolKey::for_launch(shape, Some("ubuntu".to_owned()), true),
            1,
        );
        for ready_count in 0..5 {
            ready.insert(WarmPoolKey::for_launch(shape, None, true), ready_count);
            let (next, _) =
                select_next_warm_pool_refill(&static_targets, &targets, 2, &ready, |_| true);
            let (picked_shape, picked_oci, picked_nested) =
                next.expect("nested_kvm default target should refill up to configured count");
            assert_eq!(picked_shape, shape);
            assert!(picked_oci.is_none());
            assert!(picked_nested);
        }
        ready.insert(WarmPoolKey::for_launch(shape, None, true), 5);
        let (done, _) =
            select_next_warm_pool_refill(&static_targets, &targets, 2, &ready, |_| true);
        assert!(done.is_none());
    }

    #[tokio::test]
    async fn warm_pool_in_flight_guard_wakes_matching_waiter_and_skips_mismatch() {
        let shape = WarmPoolShape {
            vcpus: 8,
            memory_mib: 8_192,
            disk_gib: 120,
        };
        let pool = Arc::new(WarmPoolState {
            targets: vec![WarmPoolTarget { count: 1, shape }],
            universal_enabled: false,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap::default(),
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            in_flight_done: Notify::new(),
            oci_lru_max: 1,
            oci_lru_ttl: Duration::from_secs(60),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(210_000, WARM_POOL_UID_CAPACITY).unwrap(),
            ),
            next_seq: AtomicU64::new(0),
        });

        // Nothing in flight -> immediate false.
        assert!(
            !pool
                .wait_for_in_flight_standby(8, 8_192, 120, None, false, Duration::from_millis(200))
                .await
        );

        let guard = InFlightStandbyMemGuard::acquire(
            Arc::clone(&pool),
            8_320,
            WarmPoolKey::default_image(shape),
            shape,
            None,
            false,
        );
        assert_eq!(pool.in_flight_memory_mib.load(Ordering::Acquire), 8_320);

        // Non-matching shape or mismatched nested_kvm returns false immediately.
        assert!(
            !pool
                .wait_for_in_flight_standby(8, 16_384, 120, None, false, Duration::from_secs(5))
                .await
        );
        assert!(
            !pool
                .wait_for_in_flight_standby(8, 8_192, 120, None, true, Duration::from_secs(5))
                .await
        );

        // Matching shape blocks until guard releases and then returns true.
        let pool_waiter = Arc::clone(&pool);
        let waiter = tokio::spawn(async move {
            pool_waiter
                .wait_for_in_flight_standby(8, 8_192, 120, None, false, Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        guard.release_now();
        assert!(waiter.await.unwrap());
        assert_eq!(pool.in_flight_memory_mib.load(Ordering::Acquire), 0);
        assert!(
            pool.in_flight_standbys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn universal_in_flight_waiter_matches_larger_shapes_and_ignores_unrelated_flights() {
        let base_shape = crate::hosted_guest_warm_pool::UNIVERSAL_WARM_POOL_BASE_SHAPE;
        let pool = Arc::new(WarmPoolState {
            targets: vec![WarmPoolTarget {
                count: 4,
                shape: base_shape,
            }],
            universal_enabled: true,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap::default(),
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(6)),
            in_flight_done: Notify::new(),
            oci_lru_max: 4,
            oci_lru_ttl: Duration::from_secs(60),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(210_000, WARM_POOL_UID_CAPACITY).unwrap(),
            ),
            next_seq: AtomicU64::new(0),
        });

        let matching_guard = InFlightStandbyMemGuard::acquire(
            Arc::clone(&pool),
            224,
            WarmPoolKey::default_image(base_shape),
            base_shape,
            None,
            false,
        );
        let unrelated_guard = InFlightStandbyMemGuard::acquire(
            Arc::clone(&pool),
            224,
            WarmPoolKey::for_launch(base_shape, None, true),
            base_shape,
            None,
            true,
        );
        assert_eq!(pool.in_flight_memory_mib.load(Ordering::Acquire), 448);

        // Request for 8c/16G/120G matches the universal 1c/1G/120G in-flight standby.
        let pool_waiter = Arc::clone(&pool);
        let waiter = tokio::spawn(async move {
            pool_waiter
                .wait_for_in_flight_standby(8, 16_384, 120, None, false, Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Completing the unrelated nested_kvm flight must NOT wake the non-nested waiter prematurely.
        unrelated_guard.release_now();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        // Completing the matching universal flight wakes the waiter and returns true.
        matching_guard.release_now();
        assert!(waiter.await.unwrap());
        assert_eq!(pool.in_flight_memory_mib.load(Ordering::Acquire), 0);
    }

    #[test]
    fn standby_reply_deserializes_with_and_without_api_socket() {
        let legacy: HostedSupervisorReply =
            serde_json::from_str(r#"{"status":"standby","pid":42,"prebooted":true}"#).unwrap();
        assert!(matches!(
            legacy,
            HostedSupervisorReply::Standby {
                pid: 42,
                prebooted: true,
                api_socket: None,
                protocol_version: None,
            }
        ));
        let modern: HostedSupervisorReply = serde_json::from_str(
            r#"{"status":"standby","pid":43,"prebooted":true,"api_socket":"/run/ch.sock"}"#,
        )
        .unwrap();
        assert!(matches!(
            modern,
            HostedSupervisorReply::Standby {
                pid: 43,
                prebooted: true,
                api_socket: Some(ref p),
                protocol_version: None,
            } if p == Path::new("/run/ch.sock")
        ));
    }

    #[tokio::test]
    async fn probe_hosted_guest_capabilities_fails_closed_for_legacy_and_accepts_advertised() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();

        // 1. Pre-#8707 binary exits non-zero on `__hosted-capabilities` -> false.
        let legacy_bin = dir.path().join("cw-legacy");
        fs::write(&legacy_bin, "#!/bin/sh\nexit 2\n").unwrap();
        fs::set_permissions(&legacy_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let legacy_caps = probe_hosted_guest_capabilities(&legacy_bin).await;
        assert!(!legacy_caps.inline_bind_async_access);

        // 2. Malformed stdout fails closed -> false.
        let bad_bin = dir.path().join("cw-malformed");
        fs::write(&bad_bin, "#!/bin/sh\necho 'not-json'\n").unwrap();
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let bad_caps = probe_hosted_guest_capabilities(&bad_bin).await;
        assert!(!bad_caps.inline_bind_async_access);

        // 3. Missing binary fails closed -> false.
        let missing_caps = probe_hosted_guest_capabilities(&dir.path().join("missing-cw")).await;
        assert!(!missing_caps.inline_bind_async_access);

        // 4. Capable binary advertising `inline_bind_async_access: true` -> true.
        let capable_bin = dir.path().join("cw-capable");
        fs::write(
            &capable_bin,
            "#!/bin/sh\nif [ \"$1\" = \"__hosted-capabilities\" ]; then echo '{\"inline_bind_async_access\":true}'; exit 0; fi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&capable_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let capable_caps = probe_hosted_guest_capabilities(&capable_bin).await;
        assert!(capable_caps.inline_bind_async_access);
    }

    #[test]
    fn fresh_engine_root_guard_removes_orphaned_slot_on_drop_and_preserves_defused_or_resumed() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Armed guard dropped on launch error or HTTP-timeout future cancellation
        //    removes the freshly created `<state_root>/r/0` directory completely.
        let orphan_slot = dir.path().join("r/0");
        fs::create_dir_all(orphan_slot.join("state")).unwrap();
        fs::write(orphan_slot.join("init_data.toml"), b"init-data").unwrap();
        fs::write(
            orphan_slot.join("state/confidential-workspace.raw"),
            b"ciphertext",
        )
        .unwrap();
        {
            let _guard = FreshEngineRootGuard::armed(orphan_slot.clone());
        }
        assert!(
            !orphan_slot.exists(),
            "dropping armed FreshEngineRootGuard must remove orphaned r/0"
        );

        // 2. Defused guard (successful registration in engine_roots/VmStore) preserves r/1.
        let registered_slot = dir.path().join("r/1");
        fs::create_dir_all(&registered_slot).unwrap();
        {
            let mut guard = FreshEngineRootGuard::armed(registered_slot.clone());
            guard.defuse();
        }
        assert!(registered_slot.is_dir());

        // 3. Disarmed guard (stop_vm -> start_vm resume of existing confidential VM)
        //    never removes the persisted encrypted workspace directory.
        let resumed_slot = dir.path().join("r/2");
        fs::create_dir_all(resumed_slot.join("state")).unwrap();
        fs::write(
            resumed_slot.join("state/confidential-workspace.raw"),
            b"persisted-ciphertext",
        )
        .unwrap();
        {
            let _guard = FreshEngineRootGuard::disarmed();
        }
        assert!(
            resumed_slot
                .join("state/confidential-workspace.raw")
                .is_file()
        );
    }

    #[tokio::test]
    async fn try_restore_golden_snapshot_fails_closed_for_confidential_sev_snp() {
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
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let backend = HostedGuestVmmBackend {
            state_root: state_root.clone(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMapEntry::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool: None,
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(None),
            golden_snapshots: Some(GoldenSnapshotState::new(
                state_root.join("golden"),
                state_root.join("golden-staging"),
                220_000,
                DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES,
            )),
            dm_thin: None,
            oci_image_cache: Arc::new(OciImageCacheState::new(
                state_root.join("oci-images"),
                state_root.join("oci-images-staging"),
                230_000,
                DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
            )),
            golden_pull_vm: GoldenPullVmState::new(
                state_root.join("golden-pull-vm"),
                state_root.join("golden-pull-vm-staging"),
                GoldenPullVmConfig::disabled(),
            ),
            oci_preseed: OciPreseedState::new(OciPreseedConfig::from_lookup(|_| None)),
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: None,
        };
        let conf_spec = VmmLaunchSpec {
            vm_id: "sbx-conf-1".to_owned(),
            vm_state_dir: dir.path().join("vms/sbx-conf-1"),
            uid_slot: crate::uid_pool::UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: crate::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            kernel_path: PathBuf::from("/vmlinux"),
            disk_path: PathBuf::from("/disk.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: Some("docker.io/library/ubuntu:24.04".to_owned()),
            restore_generation: None,
            inline_binding: None,
            confidential: Some(crate::confidential::ConfidentialVmmSpec {
                igvm_path: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
                host_data_hex: "a".repeat(64),
                init_data_disk_path: dir.path().join("init-data.bin"),
            }),
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        let err = backend
            .try_restore_golden_snapshot(
                &conf_spec,
                "11111111-2222-3333-4444-555555555555",
                "daemon-tok",
                "egress-tok",
                None,
                None,
                None,
                None,
            )
            .await
            .expect("confidential SEV-SNP must return explicit refusal")
            .expect_err("confidential SEV-SNP must fail closed");
        assert!(
            err.to_string().contains("confidential SEV-SNP"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn oci_image_cache_evicts_lru_directories_when_exceeding_bound() {
        let dir = tempfile::tempdir().unwrap();
        let cache = OciImageCacheState::new(
            dir.path().join("oci-images"),
            dir.path().join("oci-images-staging"),
            230_000,
            2,
        );
        for key in ["key-1", "key-2", "key-3"] {
            let entry_dir = cache.dir_for_key(key);
            fs::create_dir_all(&entry_dir).unwrap();
            fs::write(entry_dir.join("image.raw"), b"img").unwrap();
        }
        assert!(cache.record_and_evict("key-1").is_empty());
        assert!(cache.record_and_evict("key-2").is_empty());
        let evicted = cache.record_and_evict("key-3");
        assert_eq!(evicted, vec!["key-1".to_owned()]);
        assert!(!cache.dir_for_key("key-1").exists());
        assert!(cache.dir_for_key("key-2").exists());
        assert!(cache.dir_for_key("key-3").exists());
    }

    #[test]
    fn oci_image_cache_load_ready_rejects_unsealed_or_truncated_image_disk() {
        let dir = tempfile::tempdir().unwrap();
        let cache = OciImageCacheState::new(
            dir.path().join("oci-images"),
            dir.path().join("oci-images-staging"),
            230_000,
            4,
        );
        let key = OciImageCacheState::key_for("docker.io/library/ubuntu:24.04");
        let entry_dir = cache.dir_for_key(&key);
        fs::create_dir_all(&entry_dir).unwrap();
        let disk_path = entry_dir.join("image.raw");
        let record_path = entry_dir.join("record.json");
        let record = CustomImageDiskRecord {
            format_version: codewire_local_vmm::image_disk::IMAGE_DISK_FORMAT_VERSION,
            build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            image_reference: "docker.io/library/ubuntu:24.04".to_owned(),
            disk_bytes: 4096,
            erofs_layers: Vec::new(),
        };
        fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o444)).unwrap();

        // Writable image.raw must be rejected so startup never stages an unsealed disk.
        fs::write(&disk_path, vec![0x11_u8; 4096]).unwrap();
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            cache
                .load_ready(&key, "docker.io/library/ubuntu:24.04")
                .is_none(),
            "writable image.raw must not be admitted as ready"
        );

        // Truncated read-only image.raw must also be rejected.
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&disk_path, vec![0x11_u8; 1024]).unwrap();
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(
            cache
                .load_ready(&key, "docker.io/library/ubuntu:24.04")
                .is_none(),
            "size-mismatched image.raw must not be admitted as ready"
        );

        // Properly sealed 0o444 image.raw matching record.disk_bytes is admitted.
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&disk_path, vec![0x11_u8; 4096]).unwrap();
        fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o444)).unwrap();
        let loaded = cache
            .load_ready(&key, "docker.io/library/ubuntu:24.04")
            .expect("sealed 0o444 cache entry must load");
        assert_eq!(loaded.build_id, "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn oci_and_golden_caches_rehydrate_on_restart_and_protect_in_flight_under_pressure() {
        let dir = tempfile::tempdir().unwrap();
        let oci_root = dir.path().join("oci-images");
        let oci_staging = dir.path().join("oci-images-staging");
        let golden_root = dir.path().join("golden");
        let golden_staging = dir.path().join("golden-staging");
        fs::create_dir_all(&oci_root).unwrap();
        fs::create_dir_all(&golden_root).unwrap();

        // Populate two valid sealed OCI image cache dirs before "restart".
        let k_old = OciImageCacheState::key_for("docker.io/library/alpine:3.19");
        let k_new = OciImageCacheState::key_for("docker.io/library/alpine:3.20");
        for (key, img_ref) in [
            (&k_old, "docker.io/library/alpine:3.19"),
            (&k_new, "docker.io/library/alpine:3.20"),
        ] {
            let entry_dir = oci_root.join(key);
            fs::create_dir_all(&entry_dir).unwrap();
            let disk = entry_dir.join("image.raw");
            fs::write(&disk, vec![0x22_u8; 4096]).unwrap();
            let rec = CustomImageDiskRecord {
                format_version: codewire_local_vmm::image_disk::IMAGE_DISK_FORMAT_VERSION,
                image_reference: img_ref.to_owned(),
                build_id: "0123456789abcdef0123456789abcdef".to_owned(),
                disk_bytes: 4096,
                erofs_layers: Vec::new(),
            };
            fs::write(
                entry_dir.join("record.json"),
                serde_json::to_vec(&rec).unwrap(),
            )
            .unwrap();
            fs::set_permissions(&disk, fs::Permissions::from_mode(0o444)).unwrap();
        }
        // Make k_old older than k_new.
        let now = std::time::SystemTime::now();
        fs::File::open(oci_root.join(&k_old))
            .unwrap()
            .set_modified(now - Duration::from_secs(300))
            .unwrap();

        // Rehydrate OCI cache on restart: both entries survive in LRU.
        let oci_restarted = OciImageCacheState::new(oci_root.clone(), oci_staging, 230_000, 8);
        assert_eq!(oci_restarted.lru.lock().unwrap().len(), 2);

        // Protect k_old as in-flight: pressure eviction must skip k_old and evict k_new instead.
        oci_restarted
            .in_flight
            .lock()
            .unwrap()
            .insert(k_old.clone(), Arc::new(Notify::new()));
        let oci_outcome = oci_restarted.evict_oci_images_for_pressure(4096);
        assert_eq!(oci_outcome.evicted_entries, 1);
        assert!(oci_outcome.reclaimed_bytes >= 4096);
        assert!(
            oci_root.join(&k_old).exists(),
            "in-flight OCI image must never be evicted"
        );
        assert!(
            !oci_root.join(&k_new).exists(),
            "unprotected OCI image must be evicted"
        );

        // Populate two dynamic golden snapshot dirs before "restart".
        for (key, age_secs) in [("golden-old", 300_u64), ("golden-new", 60)] {
            let gdir = golden_root.join(key);
            fs::create_dir_all(&gdir).unwrap();
            fs::write(gdir.join(GOLDEN_MANIFEST_FILE), vec![0x33_u8; 4096]).unwrap();
            fs::File::open(&gdir)
                .unwrap()
                .set_modified(now - Duration::from_secs(age_secs))
                .unwrap();
        }

        // Rehydrate golden cache on restart: surviving dynamic golden snapshots are retained
        // in `keep_set` so `prune_stale_golden_snapshots` does not delete them!
        let golden_restarted =
            GoldenSnapshotState::new(golden_root.clone(), golden_staging, 220_000, 8);
        let (_evicted, keep) = golden_restarted.evict_and_keep_set();
        assert!(keep.contains("golden-old"));
        assert!(keep.contains("golden-new"));

        // Mark golden-old in-flight: pressure eviction must skip golden-old and evict golden-new.
        golden_restarted
            .in_flight
            .lock()
            .unwrap()
            .insert("golden-old".to_owned());
        let (evicted_key, reclaimed) = golden_restarted
            .evict_one_for_pressure()
            .expect("must evict unprotected golden-new");
        assert_eq!(evicted_key, "golden-new");
        assert!(reclaimed >= 4096);
        assert!(golden_root.join("golden-old").exists());
        assert!(!golden_root.join("golden-new").exists());

        // Active restore lease must also protect golden-old even after in_flight clears.
        golden_restarted
            .in_flight
            .lock()
            .unwrap()
            .remove("golden-old");
        let restore_lease = golden_restarted.acquire_restore_lease("golden-old");
        assert!(
            golden_restarted.evict_one_for_pressure().is_none(),
            "actively restoring golden snapshot must never be evicted"
        );
        drop(restore_lease);
        let (evicted_after_lease, _) = golden_restarted
            .evict_one_for_pressure()
            .expect("golden-old becomes evictable once restore lease drops");
        assert_eq!(evicted_after_lease, "golden-old");

        // In-flight OCI pull must block EROFS layer pressure eviction until the pull completes.
        let erofs_dir = oci_restarted.erofs_layer_cache_dir();
        fs::create_dir_all(&erofs_dir).unwrap();
        let orphan_layer = "e".repeat(64);
        let orphan_path = erofs_dir.join(format!("{orphan_layer}.erofs"));
        fs::write(&orphan_path, vec![0x44; 8192]).unwrap();
        fs::set_permissions(&orphan_path, fs::Permissions::from_mode(0o444)).unwrap();
        let blocked = oci_restarted.evict_erofs_for_pressure(8192);
        assert_eq!(
            blocked.evicted_entries, 0,
            "EROFS pressure eviction must pause while an OCI pull is in flight"
        );
        oci_restarted.in_flight.lock().unwrap().clear();
        let unblocked = oci_restarted.evict_erofs_for_pressure(8192);
        assert_eq!(unblocked.evicted_entries, 1);
        assert_eq!(unblocked.reclaimed_bytes, 8192);

        // Active OCI staging lease must protect k_old even after in_flight clears.
        let oci_lease = oci_restarted.active_leases.acquire(&k_old);
        let blocked_oci = oci_restarted.evict_oci_images_for_pressure(4096);
        assert_eq!(
            blocked_oci.evicted_entries, 0,
            "actively staged OCI image must never be evicted"
        );
        assert!(oci_root.join(&k_old).exists());
        drop(oci_lease);
        let unblocked_oci = oci_restarted.evict_oci_images_for_pressure(4096);
        assert_eq!(unblocked_oci.evicted_entries, 1);
        assert!(!oci_root.join(&k_old).exists());
    }

    #[test]
    fn oci_image_cache_eviction_prunes_orphaned_erofs_layers_while_keeping_shared_base() {
        let dir = tempfile::tempdir().unwrap();
        let cache = OciImageCacheState::new_with_erofs_limits(
            dir.path().join("oci-images"),
            dir.path().join("oci-images-staging"),
            230_000,
            2,
            3,
            64 * 1024,
        );
        let erofs_dir = cache.erofs_layer_cache_dir();
        fs::create_dir_all(&erofs_dir).unwrap();

        let shared_base = "a".repeat(64);
        let unique_1 = "1".repeat(64);
        let unique_2 = "2".repeat(64);
        let unique_3 = "3".repeat(64);
        for digest in [&shared_base, &unique_1, &unique_2, &unique_3] {
            let p = erofs_dir.join(format!("{digest}.erofs"));
            fs::write(&p, vec![0x55_u8; 4096]).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
        }

        let write_img = |key: &str, image_ref: &str, layers: Vec<String>| {
            let entry_dir = cache.dir_for_key(key);
            fs::create_dir_all(&entry_dir).unwrap();
            fs::write(entry_dir.join("image.raw"), b"img").unwrap();
            let rec = CustomImageDiskRecord {
                format_version: codewire_local_vmm::image_disk::IMAGE_DISK_FORMAT_VERSION,
                image_reference: image_ref.to_owned(),
                build_id: format!("build-{key}"),
                disk_bytes: 4096,
                erofs_layers: layers,
            };
            fs::write(
                entry_dir.join("record.json"),
                serde_json::to_vec(&rec).unwrap(),
            )
            .unwrap();
        };

        write_img(
            "img-1",
            "docker.io/library/app1:latest",
            vec![shared_base.clone(), unique_1.clone()],
        );
        write_img(
            "img-2",
            "docker.io/library/app2:latest",
            vec![shared_base.clone(), unique_2.clone()],
        );
        write_img(
            "img-3",
            "docker.io/library/app3:latest",
            vec![shared_base.clone(), unique_3.clone()],
        );

        assert!(cache.record_and_evict("img-1").is_empty());
        assert!(cache.record_and_evict("img-2").is_empty());
        let evicted = cache.record_and_evict("img-3");
        assert_eq!(evicted, vec!["img-1".to_owned()]);

        // `img-1`'s orphaned unique layer is evicted to satisfy erofs_max_entries=3,
        // while `shared_base`, `unique_2`, and `unique_3` remain protected.
        assert!(!erofs_dir.join(format!("{unique_1}.erofs")).exists());
        assert!(erofs_dir.join(format!("{shared_base}.erofs")).is_file());
        assert!(erofs_dir.join(format!("{unique_2}.erofs")).is_file());
        assert!(erofs_dir.join(format!("{unique_3}.erofs")).is_file());
    }

    #[test]
    fn oci_image_cache_new_with_erofs_limits_preserves_entries_above_default_cap_and_enforces_strict_sidecar()
     {
        let dir = tempfile::tempdir().unwrap();
        let oci_root = dir.path().join("oci-images");
        let staging_root = dir.path().join("oci-images-staging");
        let erofs_dir = dir.path().join("erofs-layer-cache");
        let staging_blobs = dir.path().join("staging-blobs");
        fs::create_dir_all(&staging_blobs).unwrap();

        // Seed 260 valid sealed `.erofs` + `.erofs.sha256` entries (> DEFAULT_MAX_EROFS_CACHE_ENTRIES = 256).
        let seed_cache = NvmeErofsLayerCache::new(erofs_dir.clone(), 512, 64 * 1024 * 1024);
        for idx in 0..260usize {
            let digest = format!("{idx:064x}");
            let src = staging_blobs.join(format!("l-{idx}.erofs"));
            fs::write(&src, vec![u8::try_from((idx % 250) + 1).unwrap(); 4096]).unwrap();
            seed_cache
                .promote_staged_file(&src, &digest, None, None)
                .unwrap();
        }
        // Also plant a sidecar-less blob to prove strict_sidecar(true) is wired at startup.
        let sidecarless = "f".repeat(64);
        let sidecarless_path = erofs_dir.join(format!("{sidecarless}.erofs"));
        fs::write(&sidecarless_path, vec![0xEE; 4096]).unwrap();
        fs::set_permissions(&sidecarless_path, fs::Permissions::from_mode(0o444)).unwrap();

        let state = OciImageCacheState::new_with_erofs_limits(
            oci_root,
            staging_root,
            230_000,
            16,
            300,
            64 * 1024 * 1024,
        );
        assert!(state.erofs_cache.strict_sidecar());
        let stats = state.erofs_cache.stats();
        assert_eq!(stats.max_entries, 300);
        assert_eq!(
            stats.retained_entries, 260,
            "configured cap (300) must retain all 260 entries without premature default-cap eviction"
        );
        assert_eq!(stats.evictions, 0);
        assert!(
            !sidecarless_path.exists(),
            "strict_sidecar(true) must quarantine sidecar-less blobs on startup"
        );
    }

    #[test]
    fn oci_cached_lease_pins_erofs_layers_against_concurrent_record_and_evict() {
        let dir = tempfile::tempdir().unwrap();
        let cache = OciImageCacheState::new_with_erofs_limits(
            dir.path().join("oci-images"),
            dir.path().join("oci-images-staging"),
            230_000,
            1,
            1,
            4096,
        );
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();

        let base_digest = "a".repeat(64);
        let src_base = staging.join("base.erofs");
        fs::write(&src_base, vec![0x11; 4096]).unwrap();
        cache
            .erofs_cache
            .promote_staged_file(&src_base, &base_digest, None, None)
            .unwrap();

        let other_digest = "b".repeat(64);
        let src_other = staging.join("other.erofs");
        fs::write(&src_other, vec![0x22; 4096]).unwrap();
        cache
            .erofs_cache
            .promote_staged_file(&src_other, &other_digest, None, None)
            .unwrap();

        let cached = CachedOciImage {
            cache_dir: cache.dir_for_key("img-active"),
            image_ref: "docker.io/library/alpine:3.20".to_owned(),
            build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            erofs_layer_disks: vec![crate::erofs_nvme_cache::erofs_layer_path(
                &cache.erofs_layer_cache_dir(),
                &base_digest,
            )],
        };

        let lease = cache
            .acquire_lease_for_cached(&cached)
            .expect("lease acquired");
        // Trigger `record_and_evict` with cap=1; `base_digest` is pinned by the
        // lease and MUST survive while unpinned `other_digest` is evicted.
        let _ = cache.record_and_evict("img-new");
        assert!(cache.erofs_cache.admit_layer(&base_digest).is_ok());
        assert!(
            !crate::erofs_nvme_cache::erofs_layer_path(
                &cache.erofs_layer_cache_dir(),
                &other_digest
            )
            .exists()
        );
        drop(lease);
    }

    #[test]
    fn hosted_passthrough_env_keys_are_all_allowlisted_for_hosted_control() {
        for key in HOSTED_PASSTHROUGH_ENV_KEYS {
            assert!(
                codewire_vmm_guest_probe::hosted_control::HOSTED_ENVIRONMENT_NAMES.contains(key),
                "HOSTED_PASSTHROUGH_ENV_KEYS entry {key} must be in HOSTED_ENVIRONMENT_NAMES"
            );
        }
    }

    #[test]
    fn oci_mirror_env_validates_hosted_settings_and_reaches_phase1_pull_vm() {
        let env = HashMap::from([
            (
                "CODEWIRE_WORKSPACE_BINDING_URL",
                "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087",
            ),
            ("CODEWIRE_WORKSPACE_BINDING_ADDR", "10.44.173.213:8087"),
            ("CODEWIRE_EGRESS_STREAM_ADDR", "10.44.76.238:8089"),
            ("CODEWIRE_API_ADDR", "10.44.0.44:443"),
            ("CODEWIRE_DERP_ADDR", "derp.example.test=10.44.247.174:8443"),
            ("CODEWIRE_CLUSTER_DNS_IP", "10.44.0.10"),
            (CW_METAL_OCI_MIRROR_ADDR_COMPAT_ENV, "10.44.0.50:5000"),
        ]);
        let lookup = |key: &str| env.get(key).map(|v| (*v).to_owned());
        let config = MetalHostedGuestConfig {
            runtime_root: PathBuf::from("/opt/codewire/runtime"),
            cw_binary: PathBuf::from("/opt/codewire/runtime/cw"),
            image_disk_dir: PathBuf::from("/image"),
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            image_disk_id: "img-test".to_owned(),
            image_disk_build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            platform_peers: vec!["10.44.76.238:8089".parse().unwrap()],
            binding_tls_roots_dir: PathBuf::from("/nonexistent/binding-roots"),
            hosted_env: collect_hosted_passthrough_env(lookup),
            oci_mirror_addr: read_oci_mirror_addr(lookup),
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let spec = MetalHostedVmSpec {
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
        };

        // Phase 2 workspace daemon settings must validate and must not carry the
        // Phase 1 OCI mirror env var.
        let settings =
            codewire_local_vmm::pod_runtime::metal_guest::build_hosted_settings(&config, &spec)
                .expect("HostedSettings must pass hosted_control validation");
        settings
            .validate()
            .expect("HostedSettings.environment must satisfy HOSTED_ENVIRONMENT_NAMES");
        assert!(
            !settings
                .environment
                .contains_key(CW_METAL_OCI_MIRROR_ADDR_COMPAT_ENV)
        );
        assert!(
            !settings
                .environment
                .contains_key(CW_METAL_OCI_MIRROR_ADDR_ENV)
        );

        // Phase 1 OCI pull VM must resolve the mirror address and produce a
        // valid HostedOciPull control payload.
        let resolved = resolve_metal_oci_mirror_addr(&config)
            .expect("valid OCI mirror address must resolve")
            .expect("Phase 1 OCI pull VM must receive the configured mirror");
        assert_eq!(resolved, "10.44.0.50:5000".parse::<SocketAddrV4>().unwrap());
        let pull_msg = codewire_vmm_guest_probe::hosted_control::HostedOciPull {
            image_reference: "docker.io/library/ubuntu:24.04".to_owned(),
            build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            pod_uid: uuid::Uuid::new_v4(),
            egress_stream_addr: "10.44.76.238:8089".to_owned(),
            cluster_dns_ip: Some("10.44.0.10".to_owned()),
            egress_token: "cwmv2_egress_test_token_0123456789".to_owned(),
            oci_mirror_addr: Some(resolved.to_string()),
            erofs_enabled: true,
            cached_erofs_layers: Vec::new(),
        };
        pull_msg
            .validate()
            .expect("HostedOciPull with resolved mirror must pass hosted_control validation");

        // Canonical CODEWIRE_OCI_MIRROR_ADDR takes precedence over the legacy
        // CODEWIRE_POD_RUNTIME_OCI_MIRROR_ADDR alias when both are set.
        let both = HashMap::from([
            (CW_METAL_OCI_MIRROR_ADDR_ENV, "10.45.0.50:5000"),
            (CW_METAL_OCI_MIRROR_ADDR_COMPAT_ENV, "10.44.0.50:5000"),
        ]);
        assert_eq!(
            read_oci_mirror_addr(|key| both.get(key).map(|v| (*v).to_owned())).as_deref(),
            Some("10.45.0.50:5000")
        );
    }

    #[test]
    fn cold_boot_enables_signed_inline_binding_and_excludes_confidential() {
        let binding = codewire_vmm_guest_probe::hosted_control::SignedInlineBinding {
            environment_id: "5f0c6a1e-0000-4000-8000-000000000011".to_owned(),
            pod_uid: "5f0c6a1e-0000-4000-8000-000000000022".to_owned(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: "a".repeat(64),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "b".repeat(128),
        };

        // Non-confidential ColdBoot forwards SignedInlineBinding so the guest
        // skips the outbound TLS BindWorkspace round trip.
        let selected = select_cold_boot_inline_binding(false, Some(&binding))
            .expect("non-confidential cold boot must forward inline_binding");
        assert_eq!(selected.environment_id, binding.environment_id);
        assert_eq!(selected.pod_uid, binding.pod_uid);

        // Confidential SEV-SNP ColdBoot strictly excludes SignedInlineBinding.
        assert!(
            select_cold_boot_inline_binding(true, Some(&binding)).is_none(),
            "confidential SEV-SNP cold boot must never receive SignedInlineBinding"
        );

        // Absent effective inline binding stays None.
        assert!(select_cold_boot_inline_binding(false, None).is_none());
    }

    fn make_preseed_test_backend(
        dir: &Path,
        preseed_config: crate::hosted_guest_oci_preseed::OciPreseedConfig,
        warm_pool: Option<WarmPoolState>,
        budget: Option<crate::memory_budget::WorkerMemoryBudget>,
    ) -> HostedGuestVmmBackend {
        let runtime_root = dir.join("runtime");
        let artifacts_dir = runtime_root.join("artifacts");
        fs::create_dir_all(&artifacts_dir).unwrap();
        fs::write(runtime_root.join("artifacts.lock"), b"test-artifacts-lock").unwrap();
        fs::write(
            runtime_root.join("cw-runtime.lock.json"),
            b"{\"generation\":\"test\"}",
        )
        .unwrap();
        fs::write(artifacts_dir.join("kernel"), b"test-kernel").unwrap();
        fs::write(artifacts_dir.join("initramfs.cpio.gz"), b"test-initramfs").unwrap();
        fs::write(artifacts_dir.join("cloud-hypervisor"), b"test-ch").unwrap();
        let cw_binary = dir.join("cw");
        fs::write(&cw_binary, b"test-cw").unwrap();
        let image_dir = dir.join("image");
        fs::create_dir_all(&image_dir).unwrap();
        let config = MetalHostedGuestConfig {
            runtime_root,
            cw_binary,
            image_disk_dir: image_dir,
            workspace_image: "registry.example.invalid/codewire/workspace@sha256:0000".to_owned(),
            image_disk_id: "disk-test-id".to_owned(),
            image_disk_build_id: "build-test-id".to_owned(),
            platform_peers: Vec::new(),
            binding_tls_roots_dir: dir.join("binding-roots"),
            hosted_env: std::collections::BTreeMap::new(),
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: None,
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: false,
            use_wirevm: false,
        };
        let state_root = dir.join("state");
        fs::create_dir_all(&state_root).unwrap();
        let golden = GoldenSnapshotState::new(
            state_root.join("golden"),
            state_root.join("golden-staging"),
            220_000,
            16,
        );
        let oci_image_cache = OciImageCacheState::new(
            state_root.join("oci-images"),
            state_root.join("oci-staging"),
            230_000,
            16,
        );
        HostedGuestVmmBackend {
            state_root: state_root.clone(),
            config,
            pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
            guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
            vms: Mutex::new(HashMap::new()),
            bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::default(),
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            cgroups: Mutex::new(None),
            runtime_logs: Arc::new(RuntimeLogStore::default()),
            vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
            warm_pool: warm_pool.map(Arc::new),
            warm_pool_metrics: Mutex::new(None),
            memory_budget: Mutex::new(budget),
            golden_snapshots: Some(golden),
            dm_thin: None,
            oci_image_cache: Arc::new(oci_image_cache),
            golden_pull_vm: GoldenPullVmState::new(
                state_root.join("golden-pull-vm"),
                state_root.join("golden-pull-vm-staging"),
                GoldenPullVmConfig::disabled(),
            ),
            oci_preseed: crate::hosted_guest_oci_preseed::OciPreseedState::new(preseed_config),
            nvme_evictor: Mutex::new(None),
            holder: None,
            runtime_cache_state: None,
            workspace_image_cache: None,
            adopted_vms: Mutex::new(HashMap::new()),
            aborted_launch_teardowns: Arc::default(),
            egress_interface: None,
        }
    }

    fn make_cached_oci_image(dir: &Path, image_ref: &str, build_id: &str) -> CachedOciImage {
        let img_dir = dir.join("oci-images").join(build_id);
        fs::create_dir_all(&img_dir).unwrap();
        fs::write(img_dir.join("image.raw"), b"raw-oci").unwrap();
        CachedOciImage {
            cache_dir: img_dir,
            image_ref: image_ref.to_owned(),
            build_id: build_id.to_owned(),
            erofs_layer_disks: Vec::new(),
        }
    }

    #[test]
    fn preseed_enqueues_golden_and_registers_warm_target_with_nested_kvm_keying() {
        let dir = tempfile::tempdir().unwrap();
        let shape_1c = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let shape_2c = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let targets = vec![
            WarmPoolTarget {
                count: 2,
                shape: shape_1c,
            },
            WarmPoolTarget {
                count: 2,
                shape: shape_2c,
            },
        ];
        let preseed_cfg =
            crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|k| match k {
                crate::hosted_guest_oci_preseed::CW_METAL_OCI_PRESEED_GOLDEN_NESTED_KVM_ENV => {
                    Some("true".to_owned())
                }
                _ => None,
            });
        let required = preseed_cfg.expected_golden_warm_target_count(&targets);
        let default_lru_max = resolve_oci_warm_standby_max(None, required);
        assert_eq!(default_lru_max, 4);
        let pool = WarmPoolState {
            targets,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: Some(16_384),
                max_memory_percent: Some(75),
            },
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: default_lru_max,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(210_000, WARM_POOL_UID_CAPACITY).unwrap(),
            ),
            next_seq: AtomicU64::new(0),
        };
        let budget = crate::memory_budget::WorkerMemoryBudget::new(
            32_768,
            1024,
            128,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .with_cow_working_set_mib(crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, Some(pool), Some(budget));

        let ubuntu = make_cached_oci_image(
            dir.path(),
            "docker.io/library/ubuntu:24.04",
            "ubuntu-build-2404",
        );
        let outcome = backend.enqueue_preseeded_golden_and_warm_target(&ubuntu);
        // 2 shapes (2c/8G first, 1c/1G second) x 2 nested_kvm variants (false, true) = 4 golden + 4 warm targets.
        assert_eq!(outcome.golden_enqueued, 4);
        assert_eq!(outcome.warm_targets_registered, 4);
        assert_eq!(outcome.warm_targets_deferred_admission, 0);
        assert_eq!(outcome.warm_targets_skipped_lru_full, 0);
        let registered: Vec<(WarmPoolShape, bool)> = backend
            .warm_pool
            .as_ref()
            .unwrap()
            .oci_targets
            .lock()
            .unwrap()
            .iter()
            .map(|t| (t.shape, t.nested_kvm))
            .collect();
        assert_eq!(
            registered,
            vec![
                (shape_2c, false),
                (shape_2c, true),
                (shape_1c, false),
                (shape_1c, true),
            ]
        );

        // Verify golden queue carries disjoint keys for nested_kvm=false and nested_kvm=true.
        let golden = backend.golden_snapshots.as_ref().unwrap();
        let queued_keys: Vec<(WarmPoolShape, String, bool)> = golden
            .queue
            .lock()
            .unwrap()
            .iter()
            .map(|(s, k, _, n)| (*s, k.clone(), *n))
            .collect();
        assert_eq!(queued_keys.len(), 4);
        let unique_keys: HashSet<&str> = queued_keys.iter().map(|(_, k, _)| k.as_str()).collect();
        assert_eq!(unique_keys.len(), 4);

        // Non-selected pre-seeded image (alpine) is ignored by default golden list.
        let alpine = make_cached_oci_image(
            dir.path(),
            "docker.io/library/alpine:latest",
            "alpine-build-latest",
        );
        let alpine_outcome = backend.enqueue_preseeded_golden_and_warm_target(&alpine);
        assert_eq!(alpine_outcome, PreseedWarmupOutcome::default());
    }

    #[test]
    fn preseed_respects_oci_lru_max_and_graceful_admission_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let shape_2c = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let existing_user_oci =
            make_cached_oci_image(dir.path(), "ghcr.io/team/custom:v1", "custom-user-build");

        // Case 1: oci_lru_max == 1 already occupied by an active user OCI target ->
        // golden snapshot is STILL enqueued (0 idle RAM), but preseed does NOT evict
        // the user's warm target.
        let mut initial_targets = VecDeque::new();
        upsert_oci_warm_target(
            &mut initial_targets,
            shape_2c,
            Some(existing_user_oci.clone()),
            false,
            Instant::now(),
            1,
        );
        let pool_full = WarmPoolState {
            targets: vec![WarmPoolTarget {
                count: 1,
                shape: shape_2c,
            }],
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: Some(16_384),
                max_memory_percent: Some(75),
            },
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: 1,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(initial_targets),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(210_000, WARM_POOL_UID_CAPACITY).unwrap(),
            ),
            next_seq: AtomicU64::new(0),
        };
        let budget_ok = crate::memory_budget::WorkerMemoryBudget::new(
            32_768,
            1024,
            128,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        );
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend_full = make_preseed_test_backend(
            dir.path(),
            preseed_cfg.clone(),
            Some(pool_full),
            Some(budget_ok),
        );

        let ubuntu = make_cached_oci_image(
            dir.path(),
            "docker.io/library/ubuntu:24.04",
            "ubuntu-build-2404",
        );
        let outcome_full = backend_full.enqueue_preseeded_golden_and_warm_target(&ubuntu);
        assert_eq!(outcome_full.golden_enqueued, 1);
        assert_eq!(outcome_full.warm_targets_registered, 0);
        assert_eq!(outcome_full.warm_targets_skipped_lru_full, 1);
        assert_eq!(outcome_full.warm_targets_deferred_admission, 0);
        let targets = backend_full
            .warm_pool
            .as_ref()
            .unwrap()
            .oci_targets
            .lock()
            .unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].image.as_ref().map(|i| i.build_id.as_str()),
            Some("custom-user-build")
        );

        // Case 2: Tight memory cap where can_admit_warm_standby returns false ->
        // golden snapshot is STILL enqueued (0 idle RAM), while warm target
        // registration backs off gracefully.
        let pool_tight = WarmPoolState {
            targets: vec![WarmPoolTarget {
                count: 1,
                shape: shape_2c,
            }],
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: Some(64),
                max_memory_percent: Some(5),
            },
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: 2,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(
                crate::uid_pool::UidPool::new(210_000, WARM_POOL_UID_CAPACITY).unwrap(),
            ),
            next_seq: AtomicU64::new(0),
        };
        let budget_tight = crate::memory_budget::WorkerMemoryBudget::new(
            1024,
            128,
            128,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .with_cow_working_set_mib(crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB);
        let dir2 = tempfile::tempdir().unwrap();
        let backend_tight = make_preseed_test_backend(
            dir2.path(),
            preseed_cfg,
            Some(pool_tight),
            Some(budget_tight),
        );
        let outcome_tight = backend_tight.enqueue_preseeded_golden_and_warm_target(&ubuntu);
        assert_eq!(outcome_tight.golden_enqueued, 1);
        assert_eq!(outcome_tight.warm_targets_registered, 0);
        assert_eq!(outcome_tight.warm_targets_deferred_admission, 1);
        assert!(
            backend_tight
                .warm_pool
                .as_ref()
                .unwrap()
                .oci_targets
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn fresh_fast_paths_admit_valid_file_volumes_and_fail_closed_on_incompatible_paths() {
        let dir = tempfile::tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        let vol_file = volumes_dir.join("vol-1.raw");
        fs::write(&vol_file, b"ext4").unwrap();
        let outside_file = dir.path().join("outside.raw");
        fs::write(&outside_file, b"no").unwrap();
        let symlink_file = volumes_dir.join("vol-link.raw");
        std::os::unix::fs::symlink(&outside_file, &symlink_file).unwrap();

        let mut spec = VmmLaunchSpec {
            vm_id: "sbx-vol-fast-path".to_owned(),
            vm_state_dir: dir.path().join("vms/sbx-vol-fast-path"),
            uid_slot: crate::uid_pool::UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: crate::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            kernel_path: PathBuf::from("/vmlinux"),
            disk_path: PathBuf::from("/disk.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        assert!(should_use_fresh_fast_paths(
            &spec,
            true,
            &volumes_dir,
            false
        ));
        assert!(!should_use_fresh_fast_paths(
            &spec,
            false,
            &volumes_dir,
            false
        ));

        // Valid regular file inside <state_root>/volumes is admitted for warm hot-attach.
        spec.extra_volumes.push(crate::vmm::VmmExtraVolume {
            volume_id: "vol-1".to_owned(),
            host_path: vol_file,
            serial: "CWVOL0".to_owned(),
            mount_path: "/mnt/data".to_owned(),
            read_only: false,
            direct_io: true,
        });
        assert!(should_use_fresh_fast_paths(
            &spec,
            true,
            &volumes_dir,
            false
        ));

        // dm-thin fails closed to ColdBoot --disk.
        assert!(!should_use_fresh_fast_paths(
            &spec,
            true,
            &volumes_dir,
            true
        ));

        // Confidential SEV-SNP fails closed to ColdBoot.
        let mut conf_spec = spec.clone();
        conf_spec.confidential = Some(crate::confidential::ConfidentialVmmSpec {
            igvm_path: PathBuf::from("/opt/codewire/stage0.igvm"),
            host_data_hex: "a".repeat(64),
            init_data_disk_path: dir.path().join("init.raw"),
        });
        assert!(!should_use_fresh_fast_paths(
            &conf_spec,
            true,
            &volumes_dir,
            false
        ));

        // Symlink and escaping volume paths fail closed to ColdBoot --disk.
        let mut sym_spec = spec.clone();
        sym_spec.extra_volumes[0].host_path = symlink_file;
        assert!(!should_use_fresh_fast_paths(
            &sym_spec,
            true,
            &volumes_dir,
            false
        ));
        let mut esc_spec = spec;
        esc_spec.extra_volumes[0].host_path = outside_file;
        assert!(!should_use_fresh_fast_paths(
            &esc_spec,
            true,
            &volumes_dir,
            false
        ));
    }

    #[tokio::test]
    async fn try_restore_golden_snapshot_fails_closed_for_incompatible_volumes() {
        let dir = tempfile::tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        let outside = dir.path().join("outside.raw");
        fs::write(&outside, b"no").unwrap();

        let preseed_cfg = OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);
        let spec = VmmLaunchSpec {
            vm_id: "sbx-vol-golden-bypass".to_owned(),
            vm_state_dir: dir.path().join("vms/sbx-vol-golden-bypass"),
            uid_slot: crate::uid_pool::UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: crate::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            kernel_path: PathBuf::from("/vmlinux"),
            disk_path: PathBuf::from("/disk.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: vec![crate::vmm::VmmExtraVolume {
                volume_id: "vol-1".to_owned(),
                host_path: outside,
                serial: "CWVOL0".to_owned(),
                mount_path: "/mnt/data".to_owned(),
                read_only: false,
                direct_io: true,
            }],
            vmm_backend: Default::default(),
        };
        let result = backend
            .try_restore_golden_snapshot(&spec, "claim-1", "tok-d", "tok-e", None, None, None, None)
            .await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn try_restore_golden_snapshot_bypasses_post_systemd_golden_without_inline_binding() {
        use codewire_local_vmm::pod_runtime::metal_guest::{
            GOLDEN_MANIFEST_FILE, GOLDEN_SNAPSHOT_SCHEMA_VERSION, GoldenSnapshotManifest,
        };
        use sha2::{Digest as _, Sha256};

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

        let preseed_cfg = OciPreseedConfig::from_lookup(|_| None);
        let mut backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);
        backend.config.runtime_root = runtime_root;

        let shape = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 32,
        };
        let key = compute_golden_snapshot_key_for_image_with_nested_kvm(
            &backend.config,
            shape.vcpus,
            shape.memory_mib,
            shape.disk_gib,
            None,
            false,
        )
        .unwrap();

        let golden_root = state_root.join("golden");
        let bundle = golden_root.join(&key);
        fs::create_dir_all(bundle.join("vmm")).unwrap();
        fs::create_dir_all(bundle.join("disks")).unwrap();
        let config_bytes = b"{\"cpus\":1}";
        let state_bytes = b"{\"vcpus\":1,\"ok\":true}";
        let memory_bytes = vec![0x3c_u8; 4096];
        let shared_golden_uid = "06f1fb58-d731-4a2d-9b11-a92e5024ef02".to_owned();
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: key.clone(),
            vcpus: shape.vcpus,
            memory_mib: shape.memory_mib,
            disk_gib: shape.disk_gib,
            workspace_image: backend.config.workspace_image.clone(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: format!("{:x}", Sha256::digest(config_bytes)),
            state_sha256: format!("{:x}", Sha256::digest(state_bytes)),
            memory_bytes: u64::try_from(memory_bytes.len()).unwrap(),
            setup_disk_bytes: None,
            vmm_sha256: "f".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: Some(shared_golden_uid),
            dm_thin_backed: false,
            state_bytes: Some(u64::try_from(state_bytes.len()).unwrap()),
        };
        fs::write(
            bundle.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(bundle.join("vmm/config.json"), config_bytes).unwrap();
        fs::write(bundle.join("vmm/state.json"), state_bytes).unwrap();
        fs::write(bundle.join("vmm/memory-ranges"), &memory_bytes).unwrap();
        fs::set_permissions(
            bundle.join(GOLDEN_MANIFEST_FILE),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            bundle.join("vmm/config.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            bundle.join("vmm/state.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            bundle.join("vmm/memory-ranges"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();

        let golden_state =
            GoldenSnapshotState::new(golden_root, state_root.join("golden-staging"), 220_000, 16);
        assert!(
            golden_state.has_ready(&key),
            "test golden snapshot bundle must be ready before restore attempt"
        );
        backend.golden_snapshots = Some(golden_state);

        // Two fallback / async creates (inline_binding = None) targeting the
        // same post-systemd golden snapshot must both bypass it (return None to
        // fall back to ColdBoot with unique tenant claim_uids) rather than
        // handing out the shared `prebooted_claim_uid`.
        for (idx, (vm_id, claim_uid)) in [
            (
                "sandbox-env-burst-1",
                "11111111-1111-4111-8111-111111111111",
            ),
            (
                "sandbox-env-burst-2",
                "22222222-2222-4222-8222-222222222222",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let selected = Arc::new(Mutex::new(Vec::<String>::new()));
            let selected_cb = Arc::clone(&selected);
            let cb: crate::vmm::ClaimUidSelectedCallback = Arc::new(move |uid| {
                selected_cb.lock().unwrap().push(uid.to_owned());
            });
            let spec = VmmLaunchSpec {
                vm_id: vm_id.to_owned(),
                vm_state_dir: dir.path().join("vms").join(vm_id),
                uid_slot: crate::uid_pool::UidSlot {
                    slot_index: u32::try_from(idx).unwrap(),
                    uid: 200_000 + u32::try_from(idx).unwrap(),
                    gid: 200_000 + u32::try_from(idx).unwrap(),
                },
                resources: crate::types::VmResources {
                    vcpus: 2,
                    memory_mib: 8192,
                    disk_gib: 120,
                },
                launch_mode: LaunchMode::ColdBoot,
                kernel_path: PathBuf::from("/vmlinux"),
                disk_path: PathBuf::from("/disk.raw"),
                snapshot_dir: None,
                netns_path: None,
                cgroup_path: None,
                image_ref: None,
                restore_generation: None,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                extra_volumes: Vec::new(),
                vmm_backend: Default::default(),
            };
            let result = backend
                .try_restore_golden_snapshot(
                    &spec,
                    claim_uid,
                    "tok-d",
                    "tok-e",
                    None,
                    None,
                    None,
                    Some(&cb),
                )
                .await;
            assert!(
                result.is_none(),
                "post-systemd golden restore without inline_binding must fall back to ColdBoot for {vm_id}"
            );
            assert!(
                selected.lock().unwrap().is_empty(),
                "must never select shared golden prebooted_claim_uid for {vm_id}"
            );
        }
    }

    #[test]
    fn resolve_oci_warm_standby_max_covers_configured_preseed_targets_and_honors_overrides() {
        // Unset env defaults to at least DEFAULT_OCI_WARM_STANDBY_MAX (4).
        assert_eq!(
            resolve_oci_warm_standby_max(None, 0),
            DEFAULT_OCI_WARM_STANDBY_MAX
        );
        assert_eq!(
            resolve_oci_warm_standby_max(None, 2),
            DEFAULT_OCI_WARM_STANDBY_MAX
        );
        assert_eq!(resolve_oci_warm_standby_max(None, 4), 4);
        // Larger configured pre-seed target sets expand automatically up to MAX_OCI_WARM_STANDBY_MAX.
        assert_eq!(resolve_oci_warm_standby_max(None, 10), 10);
        assert_eq!(
            resolve_oci_warm_standby_max(None, 99),
            MAX_OCI_WARM_STANDBY_MAX
        );
        // Explicit env overrides (including 0 to disable) are always honored.
        assert_eq!(resolve_oci_warm_standby_max(Some("0"), 4), 0);
        assert_eq!(resolve_oci_warm_standby_max(Some("1"), 4), 1);
        assert_eq!(resolve_oci_warm_standby_max(Some("8"), 2), 8);
        assert_eq!(
            resolve_oci_warm_standby_max(Some("99"), 2),
            MAX_OCI_WARM_STANDBY_MAX
        );
    }

    #[test]
    fn preseed_default_lru_warms_standard_2c8g_and_1c1g_without_skipping_and_prioritizes_2c8g() {
        let dir = tempfile::tempdir().unwrap();
        let shape_1c = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let shape_2c = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8192,
            disk_gib: 120,
        };
        // Match Dev/Prod CW_METAL_WARM_POOL_SHAPES order where 1c/1024MiB precedes 2c/8192MiB.
        let targets = vec![
            WarmPoolTarget {
                count: 5,
                shape: shape_1c,
            },
            WarmPoolTarget {
                count: 5,
                shape: shape_2c,
            },
        ];
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let required = preseed_cfg.expected_golden_warm_target_count(&targets);
        let default_lru_max = resolve_oci_warm_standby_max(None, required);
        assert!(default_lru_max >= 2);

        let pool = WarmPoolState {
            targets: targets.clone(),
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: Some(32_768),
                max_memory_percent: Some(75),
            },
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: default_lru_max,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(crate::uid_pool::UidPool::new(210_000, 64).unwrap()),
            next_seq: AtomicU64::new(0),
        };
        let budget = crate::memory_budget::WorkerMemoryBudget::new(
            65_536,
            1024,
            128,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .with_cow_working_set_mib(crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB);
        let backend =
            make_preseed_test_backend(dir.path(), preseed_cfg.clone(), Some(pool), Some(budget));

        let ubuntu = make_cached_oci_image(
            dir.path(),
            "docker.io/library/ubuntu:24.04",
            "ubuntu-build-2404",
        );
        let outcome = backend.enqueue_preseeded_golden_and_warm_target(&ubuntu);
        assert_eq!(outcome.golden_enqueued, 2);
        assert_eq!(outcome.warm_targets_registered, 2);
        assert_eq!(outcome.warm_targets_skipped_lru_full, 0);
        assert_eq!(outcome.warm_targets_deferred_admission, 0);

        // Verify 2c/8192MiB was registered first, followed by 1c/1024MiB.
        let registered: Vec<(WarmPoolShape, bool)> = backend
            .warm_pool
            .as_ref()
            .unwrap()
            .oci_targets
            .lock()
            .unwrap()
            .iter()
            .map(|t| (t.shape, t.nested_kvm))
            .collect();
        assert_eq!(registered, vec![(shape_2c, false), (shape_1c, false)]);

        // When explicitly capped to oci_lru_max == 1, the standard 2c/8192MiB
        // shape wins instead of 1c/1024MiB.
        let dir2 = tempfile::tempdir().unwrap();
        let pool_cap1 = WarmPoolState {
            targets,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: Some(32_768),
                max_memory_percent: Some(75),
            },
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: 1,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::new(crate::uid_pool::UidPool::new(210_000, 64).unwrap()),
            next_seq: AtomicU64::new(0),
        };
        let budget2 = crate::memory_budget::WorkerMemoryBudget::new(
            65_536,
            1024,
            128,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .with_cow_working_set_mib(crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB);
        let backend_cap1 =
            make_preseed_test_backend(dir2.path(), preseed_cfg, Some(pool_cap1), Some(budget2));
        let outcome_cap1 = backend_cap1.enqueue_preseeded_golden_and_warm_target(&ubuntu);
        assert_eq!(outcome_cap1.golden_enqueued, 2);
        assert_eq!(outcome_cap1.warm_targets_registered, 1);
        assert_eq!(outcome_cap1.warm_targets_skipped_lru_full, 1);
        let registered_cap1: Vec<(WarmPoolShape, bool)> = backend_cap1
            .warm_pool
            .as_ref()
            .unwrap()
            .oci_targets
            .lock()
            .unwrap()
            .iter()
            .map(|t| (t.shape, t.nested_kvm))
            .collect();
        assert_eq!(registered_cap1, vec![(shape_2c, false)]);
    }

    #[tokio::test]
    async fn config_for_supervisor_omits_shared_volumes_landlock_dir() {
        let dir = tempfile::tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        let preseed_cfg = OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);

        let cfg = backend.config_for_supervisor().await;
        assert!(
            cfg.hotplug_volumes_dir.is_none(),
            "supervisor config must not expose shared volumes dir in Landlock rules"
        );
    }

    #[tokio::test]
    async fn config_for_workload_supervisor_omits_pre_admitted_runtime_when_holder_active() {
        let dir = tempfile::tempdir().unwrap();
        let pre_admitted: PreAdmittedMetalRuntime = serde_json::from_value(serde_json::json!({
            "artifacts": {
                "cloud_hypervisor": {
                    "root": "/opt/codewire/runtime/runtime/artifacts",
                    "relative_path": "cloud-hypervisor",
                    "path": "/opt/codewire/runtime/runtime/artifacts/cloud-hypervisor",
                    "identity": { "device": 1, "inode": 10, "size": 1, "uid": 0, "mode": 33088, "links": 1 },
                    "ctime": [1, 0],
                    "mtime": [1, 0],
                    "size": 1,
                    "sha256": "a".repeat(64),
                    "executable": true,
                    "guest_seed_abi_verified": false,
                    "guest_checkpoint_abi_verified": false
                },
                "virtiofsd": null,
                "kernel": {
                    "root": "/opt/codewire/runtime/runtime/artifacts",
                    "relative_path": "kernel",
                    "path": "/opt/codewire/runtime/runtime/artifacts/kernel",
                    "identity": { "device": 1, "inode": 11, "size": 1, "uid": 0, "mode": 33024, "links": 1 },
                    "ctime": [1, 0],
                    "mtime": [1, 0],
                    "size": 1,
                    "sha256": "b".repeat(64),
                    "executable": false,
                    "guest_seed_abi_verified": false,
                    "guest_checkpoint_abi_verified": false
                },
                "initramfs": {
                    "root": "/opt/codewire/runtime/runtime/artifacts",
                    "relative_path": "initramfs",
                    "path": "/opt/codewire/runtime/runtime/artifacts/initramfs",
                    "identity": { "device": 1, "inode": 12, "size": 1, "uid": 0, "mode": 33024, "links": 1 },
                    "ctime": [1, 0],
                    "mtime": [1, 0],
                    "size": 1,
                    "sha256": "c".repeat(64),
                    "executable": false,
                    "guest_seed_abi_verified": false,
                    "guest_checkpoint_abi_verified": false
                },
                "igvm": null
            },
            "cw_runtime_root": "/opt/codewire/runtime/runtime",
            "cw_runtime_disk": {
                "generation": "d".repeat(64),
                "path": format!("/opt/codewire/runtime/runtime/cw-runtimes/catalogs/{}/runtime.raw", "d".repeat(64)),
                "identity": { "device": 1, "inode": 13, "size": 67108864, "uid": 0, "mode": 33024, "links": 1 },
                "manifest": {
                    "schema_version": 1,
                    "catalog": {
                        "schema_version": 1,
                        "active_sha256": "e".repeat(64),
                        "runtimes": []
                    },
                    "disk": {
                        "path": "runtime.raw",
                        "size": 67108864,
                        "sha256": "f".repeat(64)
                    }
                }
            },
            "cw_runtime_timestamps": [[1, 0], [1, 0]],
            "executable_digests": [],
            "pvh_kernel_path": null
        }))
        .expect("decode synthetic PreAdmittedMetalRuntime");

        // Direct-spawn mode (no holder): workload supervisors run in the same
        // Pod and reuse pre_admitted_runtime.
        let direct_backend = make_preseed_test_backend(
            dir.path(),
            OciPreseedConfig::from_lookup(|_| None),
            None,
            None,
        );
        direct_backend
            .pre_admitted_runtime
            .set(Some(pre_admitted.clone()))
            .expect("seed direct backend pre_admitted_runtime");
        let direct_cfg = direct_backend.config_for_workload_supervisor().await;
        assert!(
            direct_cfg.pre_admitted_runtime.is_some(),
            "direct-spawn workload supervisors share /opt/codewire/runtime and should keep pre_admitted_runtime"
        );
        assert!(direct_cfg.hotplug_volumes_dir.is_none());

        // Holder mode: workload supervisors run in cw-metal-vmm-holder's Pod
        // with a separate /opt/codewire/runtime emptyDir, so workload config
        // must omit pre_admitted_runtime while same-Pod helper config keeps it.
        let holder_backend = make_preseed_test_backend(
            dir.path(),
            OciPreseedConfig::from_lookup(|_| None),
            None,
            None,
        )
        .with_holder(Arc::new(crate::holder_client::HolderBridge::for_test(
            dir.path().join("holder.sock"),
        )));
        holder_backend
            .pre_admitted_runtime
            .set(Some(pre_admitted))
            .expect("seed holder backend pre_admitted_runtime");

        let workload_cfg = holder_backend.config_for_workload_supervisor().await;
        assert!(
            workload_cfg.pre_admitted_runtime.is_none(),
            "holder-spawned workload supervisors must not receive cw-metal-worker's pod-local pre_admitted_runtime"
        );
        assert!(workload_cfg.hotplug_volumes_dir.is_none());

        let local_helper_cfg = holder_backend.config_for_supervisor().await;
        assert!(
            local_helper_cfg.pre_admitted_runtime.is_some(),
            "same-Pod helper supervisors (OCI pull, golden capture) should still reuse pre_admitted_runtime"
        );
    }

    #[test]
    fn cleanup_uid_socket_root_removes_owned_dir_and_refuses_symlinks_and_wrong_owner() {
        let dir = tempfile::tempdir().unwrap();
        let uid = crate::fs_guard::current_euid();

        // Owned directory (even with nested files) is removed cleanly.
        let owned = dir.path().join(format!("cw-{uid}"));
        fs::create_dir_all(owned.join("abcd1234/vms")).unwrap();
        fs::write(owned.join("abcd1234/vms/stale"), b"x").unwrap();
        cleanup_uid_socket_root_in(dir.path(), uid);
        assert!(!owned.exists(), "owned /tmp/cw-<uid> dir must be removed");

        // Missing directory is a clean no-op.
        cleanup_uid_socket_root_in(dir.path(), uid);

        // Symlink at cw-<uid> must never be followed or removed.
        let target = dir.path().join("outside-target");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &owned).unwrap();
        cleanup_uid_socket_root_in(dir.path(), uid);
        assert!(target.exists(), "symlink target must remain intact");
        assert!(
            fs::symlink_metadata(&owned).is_ok(),
            "symlink at cw-<uid> must not be removed"
        );
        fs::remove_file(&owned).unwrap();

        // Directory with mismatched owner UID must not be removed.
        let other_uid = uid.saturating_add(1);
        let wrong_owner_dir = dir.path().join(format!("cw-{other_uid}"));
        fs::create_dir_all(&wrong_owner_dir).unwrap();
        cleanup_uid_socket_root_in(dir.path(), other_uid);
        assert!(
            wrong_owner_dir.exists(),
            "directory owned by a different UID must not be removed"
        );
    }

    #[tokio::test]
    async fn warm_pool_uid_pool_prevents_wraparound_and_releases_or_quarantines_on_cgroup_teardown()
    {
        struct FailingDestroyCgroupManager;
        impl crate::cgroup::CgroupManager for FailingDestroyCgroupManager {
            fn create(
                &self,
                vm_id: &str,
                resources: crate::types::VmResources,
            ) -> Result<crate::cgroup::CgroupHandle, WorkerError> {
                Ok(crate::cgroup::CgroupHandle {
                    path: PathBuf::from(format!("/mem/cg/{vm_id}")),
                    cpu_quota_us: u64::from(resources.vcpus) * crate::cgroup::DEFAULT_CPU_PERIOD_US,
                    cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
                    memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(resources.memory_mib),
                    pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
                })
            }
            fn update(
                &self,
                handle: &crate::cgroup::CgroupHandle,
                _resources: crate::types::VmResources,
            ) -> Result<crate::cgroup::CgroupHandle, WorkerError> {
                Ok(handle.clone())
            }
            fn attach_pid(
                &self,
                _handle: &crate::cgroup::CgroupHandle,
                _pid: u32,
            ) -> Result<(), WorkerError> {
                Ok(())
            }
            fn destroy(&self, handle: &crate::cgroup::CgroupHandle) -> Result<(), WorkerError> {
                Err(WorkerError::Cgroup(format!(
                    "simulated EBUSY on {}",
                    handle.path.display()
                )))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let uid_pool = Arc::new(crate::uid_pool::UidPool::new(210_000, 2).unwrap());
        let shape = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
        };
        let pool = WarmPoolState {
            targets: vec![WarmPoolTarget { count: 2, shape }],
            memory_cap: crate::memory_budget::WarmPoolMemoryCap::default(),
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            universal_enabled: true,
            in_flight_done: Notify::new(),
            oci_lru_max: 1,
            oci_lru_ttl: Duration::from_secs(60),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool: Arc::clone(&uid_pool),
            next_seq: AtomicU64::new(0),
        };
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, Some(pool), None);

        // Allocate both slots from the tracked pool; a 3rd allocation must fail
        // rather than wrapping around onto an in-use UID.
        let s0 = uid_pool.allocate().unwrap();
        let s1 = uid_pool.allocate().unwrap();
        assert_eq!(s0.uid, 210_000);
        assert_eq!(s1.uid, 210_001);
        assert!(matches!(
            uid_pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));

        // Simulate claiming both standbys for two tenant VMs.
        {
            let mut slots = backend.standby_uid_slots.lock().unwrap();
            slots.insert("vm-a".to_owned(), s0);
            slots.insert("vm-b".to_owned(), s1);
        }

        // Verified cgroup teardown releases vm-a's standby UID slot cleanly.
        backend.on_vm_cgroup_destroyed("vm-a", true);
        let recycled = uid_pool.allocate().unwrap();
        assert_eq!(recycled.uid, 210_000);

        // Failed cgroup teardown quarantines vm-b's standby UID slot permanently.
        backend.on_vm_cgroup_destroyed("vm-b", false);
        assert_eq!(uid_pool.quarantined_count(), 1);
        assert!(matches!(
            uid_pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));

        // Teardown of an unclaimed standby whose cgroup destroy fails also
        // quarantines its UID slot instead of releasing it.
        let failing_cg: Arc<dyn crate::cgroup::CgroupManager> =
            Arc::new(FailingDestroyCgroupManager);
        let standby_cg = failing_cg
            .create(
                "warm-standby-99",
                crate::types::VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
            )
            .unwrap();
        let engine_root = dir.path().join("r").join("w99");
        fs::create_dir_all(&engine_root).unwrap();
        teardown_standby_resources(
            None,
            engine_root.clone(),
            Some(standby_cg),
            recycled,
            Arc::clone(&uid_pool),
            Some(failing_cg),
        )
        .await;
        assert!(!engine_root.exists());
        assert_eq!(uid_pool.quarantined_count(), 2);
        assert_eq!(uid_pool.active_count(), 0);
    }

    #[test]
    fn scheduler_hints_advertises_ready_oci_cache_and_golden_snapshots_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let oci_root = state_root.join("oci-images");
        let golden_root = state_root.join("golden");
        fs::create_dir_all(&oci_root).unwrap();
        fs::create_dir_all(&golden_root).unwrap();

        // Seed 2 sealed OCI cache entries on disk so rehydration discovers them.
        let img_a = "docker.io/library/python:3.12-slim";
        let img_b = "ghcr.io/org/custom-api:v1";
        let key_a = OciImageCacheState::key_for(img_a);
        let key_b = OciImageCacheState::key_for(img_b);
        for (key, img, build) in [
            (&key_a, img_a, "0123456789abcdef0123456789abcdef"),
            (&key_b, img_b, "fedcba9876543210fedcba9876543210"),
        ] {
            let entry = oci_root.join(key);
            fs::create_dir_all(&entry).unwrap();
            let raw_path = entry.join("image.raw");
            fs::write(&raw_path, vec![0_u8; 4096]).unwrap();
            fs::set_permissions(&raw_path, fs::Permissions::from_mode(0o444)).unwrap();
            let rec = CustomImageDiskRecord {
                format_version: codewire_local_vmm::image_disk::IMAGE_DISK_FORMAT_VERSION,
                image_reference: img.to_owned(),
                build_id: build.to_owned(),
                disk_bytes: 4096,
                erofs_layers: Vec::new(),
            };
            let rec_path = entry.join("record.json");
            fs::write(&rec_path, serde_json::to_vec(&rec).unwrap()).unwrap();
            fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o444)).unwrap();
        }

        // Seed 2 golden snapshots on disk: one overlapping `img_a` (must deduplicate),
        // one distinct custom image `img_c`.
        let img_c = "ghcr.io/org/golden-only:v2";
        for (gkey, workspace_image) in [("golden-a", img_a), ("golden-c", img_c)] {
            let gdir = golden_root.join(gkey);
            fs::create_dir_all(&gdir).unwrap();
            let manifest = GoldenSnapshotManifest {
                schema_version:
                    codewire_local_vmm::pod_runtime::metal_guest::GOLDEN_SNAPSHOT_SCHEMA_VERSION,
                key: gkey.to_owned(),
                vcpus: 2,
                memory_mib: 8192,
                disk_gib: 120,
                workspace_image: workspace_image.to_owned(),
                checkpoint_id: uuid::Uuid::new_v4(),
                source_environment_id: uuid::Uuid::new_v4(),
                source_generation: 1,
                config_sha256: "a".repeat(64),
                state_sha256: "b".repeat(64),
                memory_bytes: 4096,
                setup_disk_bytes: None,
                vmm_sha256: "c".repeat(64),
                unified_disk: true,
                cw_runtime_catalog_generation: None,
                daemon_vsock_port: 7781,
                image_disk: None,
                prebooted_claim_uid: None,
                dm_thin_backed: false,
                state_bytes: Some(128),
            };
            fs::write(
                gdir.join(GOLDEN_MANIFEST_FILE),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }

        // Even with `warm_pool = None`, `scheduler_hints()` must advertise all
        // ready `oci_image_cache` and `golden_snapshots` entries, deduplicated.
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);
        let (warm_slots, cached_images) = backend.scheduler_hints();
        assert!(warm_slots.is_empty());
        assert_eq!(
            cached_images,
            vec![img_a.to_owned(), img_b.to_owned(), img_c.to_owned()]
        );

        // Newly published golden snapshot appears immediately, and evicted entries disappear.
        let img_d = "ghcr.io/org/live-golden:v3";
        let golden = backend.golden_snapshots.as_ref().unwrap();
        golden.touch("golden-d");
        golden.record_ready_ref("golden-d", img_d.to_owned());
        let (_, after_publish) = backend.scheduler_hints();
        assert!(after_publish.contains(&img_d.to_owned()));

        // Touch `golden-a` and `golden-d` so `golden-c` is guaranteed LRU, then evict it.
        golden.touch("golden-a");
        golden.touch("golden-d");
        let evicted = golden.evict_one_for_pressure();
        assert_eq!(evicted.map(|(k, _)| k), Some("golden-c".to_owned()));
        let (_, after_evict) = backend.scheduler_hints();
        assert_eq!(
            after_evict,
            vec![img_a.to_owned(), img_b.to_owned(), img_d.to_owned()]
        );
    }

    #[test]
    fn warm_pool_engine_root_names_never_collide_across_restarts_and_prepare_refuses_existing_dir()
    {
        let make_pool = || {
            let uid_pool = Arc::new(crate::uid_pool::UidPool::new(210_000, 4).unwrap());
            WarmPoolState {
                targets: Vec::new(),
                memory_cap: crate::memory_budget::WarmPoolMemoryCap::default(),
                cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
                ready: Mutex::new(HashMap::new()),
                in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
                in_flight_standbys: Mutex::new(HashMap::new()),
                refill_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
                universal_enabled: true,
                in_flight_done: Notify::new(),
                oci_lru_max: 1,
                oci_lru_ttl: Duration::from_secs(60),
                oci_targets: Mutex::new(VecDeque::new()),
                paused: std::sync::atomic::AtomicBool::new(false),
                refill_notify: Notify::new(),
                uid_pool,
                next_seq: AtomicU64::new(0),
            }
        };

        // Two fresh `WarmPoolState` instances (simulating a worker restart where
        // `next_seq` resets to 0) must never collide on standby engine-root dir
        // names, and every generated name must stay short (`w<12-hex>`).
        let pool_before_restart = make_pool();
        let pool_after_restart = make_pool();
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let name_a = pool_before_restart.allocate_standby_engine_root_name();
            let name_b = pool_after_restart.allocate_standby_engine_root_name();
            assert_eq!(name_a.len(), 13);
            assert!(name_a.starts_with('w'));
            assert!(name_a[1..].chars().all(|c| c.is_ascii_hexdigit()));
            assert_eq!(name_b.len(), 13);
            assert!(name_b.starts_with('w'));
            assert!(name_b[1..].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(
                seen.insert(name_a),
                "standby engine-root dir name collided across pool instances"
            );
            assert!(
                seen.insert(name_b),
                "standby engine-root dir name collided across pool instances"
            );
        }

        // `prepare_engine_root_dir` must create a fresh directory cleanly and
        // fail closed (`AlreadyExists`) if the directory already exists, never
        // touching an existing tenant's live files.
        let dir = tempfile::tempdir().unwrap();
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);
        let existing_root = dir.path().join("r").join("w0123456789ab");
        let uid = crate::fs_guard::current_euid();
        backend
            .prepare_engine_root_dir(&existing_root, uid, uid)
            .expect("first prepare_engine_root_dir on fresh path must succeed");
        let sentinel = existing_root.join("state.raw");
        fs::write(&sentinel, b"tenant-a-live-disk").unwrap();

        let err = backend
            .prepare_engine_root_dir(&existing_root, uid, uid)
            .expect_err("second prepare_engine_root_dir on existing dir must fail closed");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("file exists") || msg.contains("already exists"),
            "expected AlreadyExists error, got: {err}"
        );
        assert_eq!(
            fs::read(&sentinel).unwrap(),
            b"tenant-a-live-disk",
            "existing tenant file must remain untouched on AlreadyExists failure"
        );
    }

    fn seed_ready_golden_manifest(golden_root: &Path, key: &str) {
        let dir = golden_root.join(key);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(GOLDEN_MANIFEST_FILE), b"{}\n").unwrap();
    }

    #[test]
    fn enqueue_startup_golden_snapshots_pins_universal_base_in_holder_and_no_warm_pool_modes() {
        // 1. Holder mode with raw non-universal warm-pool shapes (e.g. 2c/8G/120G,
        //    4c/4G/120G — matching Dev/Prod after `with_holder` disables universal
        //    warm-pool collapsing): startup must still enqueue and pin
        //    UNIVERSAL_WARM_POOL_BASE_SHAPE (1c/1G/32G) FIRST, followed by the
        //    configured warm-pool shapes.
        let dir = tempfile::tempdir().unwrap();
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let raw_targets = vec![
            WarmPoolTarget {
                count: 2,
                shape: WarmPoolShape {
                    vcpus: 2,
                    memory_mib: 8_192,
                    disk_gib: 120,
                },
            },
            WarmPoolTarget {
                count: 1,
                shape: WarmPoolShape {
                    vcpus: 4,
                    memory_mib: 4_096,
                    disk_gib: 120,
                },
            },
        ];
        let mut backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None)
            .with_holder(Arc::new(crate::holder_client::HolderBridge::for_test(
                dir.path().join("holder.sock"),
            )));
        let uid_pool = Arc::new(crate::uid_pool::UidPool::new(210_000, 4).unwrap());
        backend.warm_pool = Some(Arc::new(WarmPoolState {
            targets: raw_targets.clone(),
            universal_enabled: false,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap::default(),
            cow_working_set_mib: crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
            in_flight_done: Notify::new(),
            oci_lru_max: 0,
            oci_lru_ttl: Duration::from_secs(60),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: std::sync::atomic::AtomicBool::new(false),
            refill_notify: Notify::new(),
            uid_pool,
            next_seq: AtomicU64::new(0),
        }));
        let golden = GoldenSnapshotState::new(
            dir.path().join("golden"),
            dir.path().join("golden-staging"),
            220_000,
            16,
        );
        backend.enqueue_startup_golden_snapshots(&golden);
        let queued_shapes: Vec<WarmPoolShape> = golden
            .queue
            .lock()
            .unwrap()
            .iter()
            .map(|(shape, _, _, _)| *shape)
            .collect();
        assert_eq!(
            queued_shapes,
            vec![
                UNIVERSAL_WARM_POOL_BASE_SHAPE,
                raw_targets[0].shape,
                raw_targets[1].shape,
            ],
            "holder mode startup must enqueue universal 1c/1G/32G golden first, then raw warm shapes"
        );

        // 2. No warm pool configured (`warm_pool = None`) on a file-backed node:
        //    startup must still enqueue and pin UNIVERSAL_WARM_POOL_BASE_SHAPE.
        let dir2 = tempfile::tempdir().unwrap();
        let preseed_cfg2 = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend_no_pool = make_preseed_test_backend(dir2.path(), preseed_cfg2, None, None);
        assert!(backend_no_pool.warm_pool.is_none());
        let golden2 = GoldenSnapshotState::new(
            dir2.path().join("golden"),
            dir2.path().join("golden-staging"),
            220_000,
            16,
        );
        backend_no_pool.enqueue_startup_golden_snapshots(&golden2);
        let queued_shapes2: Vec<WarmPoolShape> = golden2
            .queue
            .lock()
            .unwrap()
            .iter()
            .map(|(shape, _, _, _)| *shape)
            .collect();
        assert_eq!(
            queued_shapes2,
            vec![UNIVERSAL_WARM_POOL_BASE_SHAPE],
            "no-warm-pool file-backed startup must still pre-enqueue universal 1c/1G/32G golden"
        );
    }

    #[test]
    fn resolve_golden_snapshot_for_restore_prefers_exact_then_universal_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let preseed_cfg = crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None);
        let backend = make_preseed_test_backend(dir.path(), preseed_cfg, None, None);
        let golden = GoldenSnapshotState::new(
            dir.path().join("golden"),
            dir.path().join("golden-staging"),
            220_000,
            16,
        );

        let canonical_key = compute_golden_snapshot_key_for_image_with_nested_kvm(
            &backend.config,
            UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus,
            UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
            UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib,
            None,
            false,
        )
        .unwrap();
        let exact_2c8g = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8_192,
            disk_gib: 120,
        };
        let exact_2c8g_key = compute_golden_snapshot_key_for_image_with_nested_kvm(
            &backend.config,
            exact_2c8g.vcpus,
            exact_2c8g.memory_mib,
            exact_2c8g.disk_gib,
            None,
            false,
        )
        .unwrap();
        let custom_4c8g = WarmPoolShape {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 80,
        };

        // Seed only the universal canonical base (1c/1G/32G): both 2c/8G/120G
        // and custom 4c/8G/80G must resolve to canonical 1c/1G/32G.
        seed_ready_golden_manifest(&golden.golden_root, &canonical_key);
        let (shape, key, _lease) = backend
            .resolve_golden_snapshot_for_restore(&golden, custom_4c8g, None, false)
            .expect("custom shape must hit universal canonical golden");
        assert_eq!(shape, UNIVERSAL_WARM_POOL_BASE_SHAPE);
        assert_eq!(key, canonical_key);
        drop(_lease);

        // Seed exact 2c/8G/120G as well (e.g. holder-mode warm-pool shape):
        // 2c/8G/120G must prefer exact (zero resize), while 4c/8G/80G still
        // falls back to canonical 1c/1G/32G.
        seed_ready_golden_manifest(&golden.golden_root, &exact_2c8g_key);
        let (shape, key, _lease) = backend
            .resolve_golden_snapshot_for_restore(&golden, exact_2c8g, None, false)
            .expect("ready exact shape must be preferred over canonical");
        assert_eq!(shape, exact_2c8g);
        assert_eq!(key, exact_2c8g_key);
        drop(_lease);

        let (shape, key, _lease) = backend
            .resolve_golden_snapshot_for_restore(&golden, custom_4c8g, None, false)
            .expect("unseeded custom shape must still fall back to canonical");
        assert_eq!(shape, UNIVERSAL_WARM_POOL_BASE_SHAPE);
        assert_eq!(key, canonical_key);
        drop(_lease);

        // Nested KVM=true must never match nested_kvm=false; on miss it must
        // enqueue canonical 1c/1G/32G with nested_kvm=true.
        assert!(
            backend
                .resolve_golden_snapshot_for_restore(&golden, custom_4c8g, None, true)
                .is_none(),
            "nested_kvm=true must not reuse nested_kvm=false golden snapshot"
        );
        let queued: Vec<(WarmPoolShape, bool)> = golden
            .queue
            .lock()
            .unwrap()
            .iter()
            .map(|(s, _, _, nested)| (*s, *nested))
            .collect();
        assert_eq!(queued, vec![(UNIVERSAL_WARM_POOL_BASE_SHAPE, true)]);

        // Non-universal shape (disk_gib < 32) misses and enqueues its exact
        // shape rather than canonical 1c/1G/32G (cannot shrink ext4 online).
        let small_disk = WarmPoolShape {
            vcpus: 2,
            memory_mib: 4_096,
            disk_gib: 20,
        };
        assert!(
            backend
                .resolve_golden_snapshot_for_restore(&golden, small_disk, None, false)
                .is_none()
        );
        let last_queued = golden
            .queue
            .lock()
            .unwrap()
            .back()
            .map(|(s, _, _, nested)| (*s, *nested));
        assert_eq!(last_queued, Some((small_disk, false)));
    }

    #[test]
    fn wirevm_bypasses_ch_fresh_fast_paths() {
        let mut spec = VmmLaunchSpec {
            vm_id: "vm-wirevm-test".to_owned(),
            vm_state_dir: PathBuf::from("/tmp/vm-wirevm-test"),
            uid_slot: crate::uid_pool::UidSlot {
                slot_index: 0,
                uid: 60_000,
                gid: 60_000,
            },
            resources: crate::types::VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            kernel_path: PathBuf::from("/unused/vmlinux"),
            disk_path: PathBuf::from("/unused/disk.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: crate::types::VmmBackend::CloudHypervisor,
        };
        let volumes_dir = Path::new("/unused/volumes");
        assert!(should_use_fresh_fast_paths(&spec, true, volumes_dir, false));
        spec.vmm_backend = crate::types::VmmBackend::Wirevm;
        assert!(!should_use_fresh_fast_paths(
            &spec,
            true,
            volumes_dir,
            false
        ));
    }
}

/// Returns `true` iff a launch is eligible for the fresh warm-standby and
/// golden-snapshot fast paths. File-backed persistent volumes hot-attach via
/// per-VM `<engine_root>/volumes` hard links (`PUT /api/v1/vm.add-disk`), while
/// confidential SEV-SNP, `dm-thin`, and incompatible volume paths fail closed
/// to `ColdBoot --disk` (#9197).
fn should_use_fresh_fast_paths(
    spec: &VmmLaunchSpec,
    allow_fresh_fast_paths: bool,
    volumes_dir: &Path,
    dm_thin_enabled: bool,
) -> bool {
    matches!(spec.launch_mode, LaunchMode::ColdBoot)
        && allow_fresh_fast_paths
        && spec.restore_generation.is_none()
        && spec.confidential.is_none()
        && spec.vmm_backend == crate::types::VmmBackend::CloudHypervisor
        && (spec.extra_volumes.is_empty()
            || crate::hosted_guest_volumes::can_warm_attach_volumes(
                spec,
                volumes_dir,
                dm_thin_enabled,
            ))
}

/// Probes the staged `pod-runtime` `cw` binary once via `cw __hosted-capabilities`.
/// Always fails closed to [`HostedGuestCapabilities::default()`] on non-zero exit,
/// timeout, I/O error, or malformed JSON so pre-#8707 `pod-runtime` binaries never
/// receive an inline binding that would leave the guest without tailnet access.
async fn probe_hosted_guest_capabilities(
    cw_binary: &Path,
) -> codewire_vmm_guest_probe::hosted_control::HostedGuestCapabilities {
    let mut cmd = tokio::process::Command::new(cw_binary);
    cmd.arg("__hosted-capabilities")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = match tokio::time::timeout(Duration::from_secs(2), cmd.output()).await {
        Ok(Ok(output)) if output.status.success() => output,
        _ => return Default::default(),
    };
    serde_json::from_slice(&output.stdout).unwrap_or_default()
}

#[cfg(test)]
#[path = "hosted_guest_counters_tests.rs"]
pub(crate) mod counters_tests;
