//! `cw __pod-runtime` (#5602): the one container of a `standard` sandbox
//! Pod. It boots one VM with the local runner, over the workspace image's
//! published disk, and keeps it running for the Pod's life.
//!
//! It takes no arguments: admission pins the image and its entrypoint. The
//! paths are fixed by the Pod's shape, and the few values that differ per
//! sandbox come from the template's environment.
//!
//! The guest runs the hosted daemon with the Pod's settings and tokens. The
//! host end's network worker runs the locked policy with the Pod's platform
//! peers alone open, in both egress modes ([`EgressMode`]): in broker mode
//! the workload's traffic reaches the network only inside the daemon's stream
//! to `cw-egress`, one of those peers (#5602, design: comment 130891).

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use codewire_egress_policy::CompiledPolicy;
use codewire_egress_policy::intercept::InterceptSet;
use codewire_project::ProjectSpec;
use codewire_vmm_guest_probe::{
    MAX_SETUP_CONFIG_BYTES, SetupArchitecture, SetupBinding, Sha256Value,
};
use uuid::Uuid;

use crate::generation::{ensure_empty_root_generation, ensure_unified_root_generation};
use crate::host::path::PrivateRoot;
use crate::image_disk::{
    CUSTOM_IMAGE_DISK_ID_SENTINEL, ImageDiskAttachment, admit_published, build_id_bytes,
};
use crate::runner::ExitClass;
use crate::setup_pack::{
    CustomDiskSetupRequest, PublishedSetupRequest, ensure_custom_disk_setup_pack,
    ensure_published_setup_pack,
};
use crate::workspace::{ensure_block_state_disk, ensure_empty_state_disk};
use crate::{CloudHypervisorRunner, CreateVmRequest, RunnerConfig, RunnerError};

mod api_proxy;
mod baked_catalog;
mod boot_generation;
pub mod confidential;
mod egress_signal;
mod guest_log;
mod hibernate;
mod hosted;
pub mod live_migration;
pub mod metal_guest;
mod oci_pull;
pub mod ram_blob;
mod settings;
mod snapshot_checkpoint;
mod suspend;
mod tailnet;
#[cfg(test)]
mod tests;
mod until_stop;
pub use api_proxy::bind_host_api_proxy_listener;
pub use baked_catalog::prepare_baked_catalog;
use codewire_vmm_guest_probe::image_disk::BuildId;
pub use hosted::HostedPaths;
#[cfg(test)]
use settings::DEFAULT_ROOT_DISK_BYTES;
use settings::disks_fit;
pub use settings::{EgressMode, PodImageSource, PodSettings, VmState};
pub use tailnet::{
    HostTailnetContext, HostTailnetFuture, HostTailnetLauncher, WakeVmFn,
    bind_exclusive_tailnet_udp, bind_exclusive_udp_at, connect_guest_ssh,
};
use until_stop::run_until_stop;

/// The runtime image's own artifacts: Cloud Hypervisor, the guest kernel and
/// the guest root, with the lock that pins them.
const ARTIFACT_ROOT: &str = "/opt/codewire/runtime/artifacts";
const ARTIFACT_LOCK: &str = "/opt/codewire/runtime/artifacts.lock";
/// The sandbox's volume. The VM's disks live under `runtime/` in it.
const STATE_VOLUME: &str = "/state";
/// The workspace image's published disk, an image volume.
const IMAGE_DISK_DIRECTORY: &str = "/image";
const IMAGE_CONFIG_NAME: &str = "config.json";
/// The image index the disk's manifest came from, when it came from one.
const IMAGE_INDEX_NAME: &str = "index.json";
const MAX_IMAGE_INDEX_BYTES: u64 = 1024 * 1024;
/// The memory volume the kubelet's readiness probe reads. The probe tests
/// the same file a Kata Pod's daemon writes, `daemon/ready`.
const RUN_DIRECTORY: &str = "/codewire/run";
const READY_DIRECTORY: &str = "daemon";
const READY_NAME: &str = "ready";

const DAEMON_VSOCK_PORT: u32 = 7_777;
/// The one VM on a sandbox's volume. A template carries no environment
/// identity (the daemon learns it at the bind), so the VM's id is fixed; it
/// names the VM's files and channel, never the environment.
const POD_VM_ID: Uuid = Uuid::from_u128(0x5ead_0001_0000_4000_8000_0000_0000_0001);
const BOOT_TIMEOUT: Duration = Duration::from_secs(120);
/// Confidential first-boot budget covering Trustee KBS attestation,
/// `dm-integrity` initialization, `mkfs_ext4`, and `dm-verity` setup
/// (aligned with kubelet's 25m `runtimeRequestTimeout` on SNP nodes).
const CONFIDENTIAL_BOOT_TIMEOUT: Duration = Duration::from_secs(1_200);
/// Period for refreshing projected Kubernetes service-account tokens into a
/// running confidential SEV-SNP guest.
const CONFIDENTIAL_TOKEN_REFRESH_POLL: Duration = Duration::from_secs(30);
/// How long a restored daemon has to re-bind and send `rebind-ok\n` before
/// falling back to a clean cold boot from disks (#6647).
const REBIND_TIMEOUT: Duration = Duration::from_secs(90);
/// Inside the Pod's termination grace: the guest powers off, else the VMM stops.
const STOP_TIMEOUT: Duration = Duration::from_secs(45);
const EXIT_POLL: Duration = Duration::from_millis(500);

#[cfg(test)]
use boot_generation::GENERATION_NAME;
use boot_generation::{ensure_generation_at_least, next_generation, next_generation_after};

#[derive(Debug, thiserror::Error)]
pub enum PodRuntimeError {
    #[error("the Pod setting {0} is missing or invalid")]
    Setting(&'static str),
    #[error("the workspace image's disk is unusable: {0}")]
    ImageDisk(#[from] crate::image_disk::ImageDiskError),
    #[error("the workspace image's config is unreadable")]
    ImageConfig,
    #[error("the workspace image is not the one its disk was built from")]
    ImageMismatch,
    #[error(transparent)]
    Runner(#[from] RunnerError),
    #[error(transparent)]
    Hosted(#[from] crate::runner::HostedSendError),
    #[error(transparent)]
    CwRuntime(#[from] crate::cw_runtime::CwRuntimeError),
    #[error(transparent)]
    Policy(#[from] codewire_egress_policy::PolicyError),
    #[error(transparent)]
    Generation(#[from] crate::generation::GenerationError),
    #[error(transparent)]
    Workspace(#[from] crate::workspace::WorkspaceError),
    #[error(transparent)]
    SetupPack(#[from] crate::setup_pack::SetupPackError),
    #[error(transparent)]
    Path(#[from] crate::host::path::PathError),
    #[error("the boot counter is unreadable")]
    BootCounter,
    #[error("the VM's disks need {needed} bytes but the sandbox's volume holds {volume}")]
    DisksExceedVolume { needed: u64, volume: u64 },
    #[error(
        "the sandbox's state disk is missing from its volume, so its work is gone; refusing to boot it empty"
    )]
    StateDiskMissing,
    #[error(
        "the sandbox's sealed custom image disk is missing from its volume under CODEWIRE_VM_STATE=existing; refusing to re-pull"
    )]
    CustomImageDiskMissing,
    #[error(
        "the sandbox's volume mixes unified and legacy 3-disk VM files; refusing to boot an inconsistent disk layout"
    )]
    ConflictingDiskLayout,
    #[error("the sandbox's persisted VM state is unreadable: {0}")]
    State(#[from] crate::state::StateError),
    #[error("the isolated OCI image pull VM failed: {0}")]
    OciPull(#[from] crate::runner::OciPullError),
    #[error("the guest did not finish booting: {0}")]
    GuestFailed(String),
    #[error(transparent)]
    Confidential(#[from] confidential::ConfidentialRuntimeError),
    #[error(transparent)]
    LiveMigration(#[from] live_migration::LiveMigrationError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Where the Pod's parts are; fixed in a Pod, chosen by a test.
#[derive(Debug, Clone)]
pub struct PodPaths {
    pub artifact_root: PathBuf,
    pub artifact_lock: PathBuf,
    pub state_volume: PathBuf,
    pub image_disk: PathBuf,
    pub run_directory: PathBuf,
    /// The sealed cw runtime the guest's hosted daemon runs from.
    pub cw_runtime_lock: PathBuf,
    pub hosted: hosted::HostedPaths,
    /// Ephemeral per-operation mTLS credentials (`ca.crt`, `tls.crt`, `tls.key`)
    /// for `CODEWIRE_VM_STATE=receive-migration` (#8023).
    pub migration_tls_dir: PathBuf,
}

impl Default for PodPaths {
    fn default() -> Self {
        Self {
            artifact_root: ARTIFACT_ROOT.into(),
            artifact_lock: ARTIFACT_LOCK.into(),
            state_volume: STATE_VOLUME.into(),
            image_disk: IMAGE_DISK_DIRECTORY.into(),
            run_directory: RUN_DIRECTORY.into(),
            cw_runtime_lock: Path::new(ARTIFACT_LOCK).with_file_name("cw-runtime.lock.json"),
            hosted: hosted::HostedPaths::default(),
            migration_tls_dir: codewire_daemon_proto::POD_RUNTIME_MIGRATION_TLS_MOUNT_PATH.into(),
        }
    }
}

/// The entrypoint: boot the VM, report it ready, and stop it when the Pod is
/// deleted. Returns when the VM has ended, either way.
pub async fn run_pod_runtime() -> Result<(), PodRuntimeError> {
    run_pod_runtime_with_tailnet(None).await
}

/// [`run_pod_runtime`] with an optional host-terminated tailnet launcher.
/// When `tailnet` is `Some`, `pod-runtime` binds Pod `0.0.0.0:31000`
/// exclusively for the Pod's lifetime, injects
/// `CODEWIRE_TAILNET_HOST_TERMINATED=true` into the guest daemon's settings,
/// disables the guest UDP bridge, and terminates the workspace tailnet on the
/// host side.
pub async fn run_pod_runtime_with_tailnet(
    tailnet: Option<Arc<dyn HostTailnetLauncher>>,
) -> Result<(), PodRuntimeError> {
    crate::linux::confinement::install_pod_runtime_syscall_floor().map_err(PodRuntimeError::Io)?;
    let confidential_settings =
        confidential::PodConfidentialSettings::from_environment(|name| std::env::var(name).ok())?;
    let settings = PodSettings::from_environment(|name| std::env::var(name).ok())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    if let Some(confidential_settings) = confidential_settings {
        return run_confidential_with_tailnet(
            &settings,
            &confidential_settings,
            &PodPaths::default(),
            tailnet.is_some(),
            async move {
                terminate.recv().await;
            },
        )
        .await;
    }
    run_with_tailnet(&settings, &PodPaths::default(), tailnet, async move {
        terminate.recv().await;
    })
    .await
}

/// Boots and supervises a confidential AMD SEV-SNP sandbox VM inside
/// `pod-runtime` (`For #76`).
///
/// Enforces the untrusted-host policy (`validate_untrusted_host_policy`),
/// starts `cw __native-network-worker` BEFORE hosted control handoff so the
/// guest can attest to Trustee KBS and unlock its encrypted storage, disables
/// suspend/hibernate/snapshot and host-terminated tailnet, and periodically
/// forwards rotated projected tokens into the running guest.
pub async fn run_confidential_with_tailnet(
    settings: &PodSettings,
    confidential_settings: &confidential::PodConfidentialSettings,
    paths: &PodPaths,
    host_tailnet_enabled: bool,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), PodRuntimeError> {
    let started = std::time::Instant::now();
    confidential_settings.validate_untrusted_host_policy(
        &confidential::UntrustedHostCapabilities {
            egress_mode: settings.egress_mode,
            host_tailnet_enabled,
            host_api_proxy_enabled: std::env::var_os("CODEWIRE_SANDBOX_API_PROXY").is_some(),
            restore_generation: settings.restore_generation,
            hibernate_or_suspend_enabled: false,
            live_migration_enabled: settings.vm_state == VmState::ReceiveMigration
                || settings.migration_generation.is_some(),
            image_source: settings.image_source.clone(),
        },
    )?;

    let raw_init_data = fs::read(&confidential_settings.init_data_path)?;
    let parsed_init_data =
        codewire_vmm_guest_probe::confidential::init_data::ConfidentialInitData::parse_raw(
            &raw_init_data,
        )
        .map_err(|_| {
            confidential::ConfidentialRuntimeError::InvalidSetting(
                confidential::CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
            )
        })?;
    let workspace_mode = parsed_init_data.workspace_verity.is_some();

    let engine_root = ensure_private_dir(&paths.state_volume.join("runtime"))?;
    let runner = CloudHypervisorRunner::new(RunnerConfig {
        state_root: engine_root.clone(),
        artifact_root: paths.artifact_root.clone(),
        artifact_lock: paths.artifact_lock.clone(),
    })
    .await?;
    let (cw_runtime_root, catalog) =
        baked_catalog::resolve_cw_runtime(&engine_root, &paths.cw_runtime_lock)?;
    let runner = runner.with_cw_runtime_root(cw_runtime_root)?;

    let (image_disk, hosted_workspace_init) = if workspace_mode {
        let PodImageSource::ImageDisk {
            image_disk_id,
            build_id,
        } = &settings.image_source
        else {
            return Err(confidential::ConfidentialRuntimeError::PolicyViolation(
                "confidential SEV-SNP workspace requires published image-disk",
            )
            .into());
        };
        let image = admit_published_image(settings, paths, image_disk_id, build_id)?;
        (
            Some(image.attachment(&paths.image_disk)),
            Some(settings.workspace_init),
        )
    } else {
        (None, None)
    };

    let (hosted_settings, initial_tokens) = if workspace_mode {
        let hs = hosted::read_settings(|name| std::env::var(name).ok(), &paths.hosted, false)?;
        let tok = hosted::read_confidential_tokens(&paths.hosted, settings.egress_mode)?;
        (Some(hs), Some(tok))
    } else {
        (None, None)
    };

    let network_policy = CompiledPolicy::locked_with_platform_peers(&settings.platform_peers)?;
    let mut running = runner
        .start_confidential_snp(crate::runner::ConfidentialSnpLaunchRequest {
            vm_id: POD_VM_ID,
            generation: next_generation(&engine_root)?,
            vsock_cid: vsock_cid(POD_VM_ID),
            daemon_vsock_port: DAEMON_VSOCK_PORT,
            vcpus: settings.vcpus,
            memory_mib: settings.memory_mib,
            workspace_block_device: confidential_settings.workspace_block_device.clone(),
            init_data_path: confidential_settings.init_data_path.clone(),
            cw_runtime_catalog_generation: catalog,
            image_disk,
            hosted_workspace_init,
            docker_data_disk: workspace_mode,
            network_policy,
            udp_peers: settings.udp_peers.clone(),
        })
        .await?;
    crate::runner::confidential::emit_confidential_boot_stage_marker("confidential_vm_boot");

    let executable = fs::canonicalize(std::env::current_exe()?)?;
    // Start the host network worker BEFORE hosted control handoff so the
    // confidential guest can reach Trustee KBS (`CODEWIRE_POD_PLATFORM_PEERS`)
    // and unlock its encrypted storage before opening hosted control.
    if let Err(error) = running
        .start_network_worker(&executable, BOOT_TIMEOUT)
        .await
    {
        running.log_boot_diagnostics("start-network-worker");
        let _ = running.stop(STOP_TIMEOUT).await;
        return Err(error.into());
    }
    let stage_observer = running.spawn_boot_stage_observer(CONFIDENTIAL_BOOT_TIMEOUT);

    let mut last_tokens = initial_tokens.clone();
    if let (Some(hs), Some(tok)) = (hosted_settings, initial_tokens) {
        if let Err(error) = running
            .send_hosted_with_timeout(
                &codewire_vmm_guest_probe::hosted_control::HostedMessage::Settings(hs),
                CONFIDENTIAL_BOOT_TIMEOUT,
            )
            .await
        {
            stage_observer.abort();
            running.log_boot_diagnostics("send-hosted-settings");
            let _ = running.stop(STOP_TIMEOUT).await;
            return Err(error.into());
        }
        if let Err(error) = running
            .send_hosted_with_timeout(
                &codewire_vmm_guest_probe::hosted_control::HostedMessage::Tokens(tok),
                CONFIDENTIAL_BOOT_TIMEOUT,
            )
            .await
        {
            stage_observer.abort();
            running.log_boot_diagnostics("send-hosted-tokens");
            let _ = running.stop(STOP_TIMEOUT).await;
            return Err(error.into());
        }
    }

    let published_tasks = if workspace_mode {
        match hosted::open_direct_published_ports(&running.paths().vsock_socket).await {
            Ok(tasks) => tasks,
            Err(error) => {
                stage_observer.abort();
                running.log_boot_diagnostics("open-published-ports");
                let _ = running.stop(STOP_TIMEOUT).await;
                return Err(error);
            }
        }
    } else {
        Vec::new()
    };

    let stage = match running
        .authenticated_guest_terminal_stage(CONFIDENTIAL_BOOT_TIMEOUT)
        .await
    {
        Ok(stage) => {
            stage_observer.abort();
            stage
        }
        Err(error) => {
            stage_observer.abort();
            running.log_boot_diagnostics("terminal-stage");
            for task in published_tasks {
                task.abort();
            }
            let _ = running.stop(STOP_TIMEOUT).await;
            return Err(error.into());
        }
    };
    if stage.is_failure() {
        running.log_boot_diagnostics("guest-failed");
        for task in published_tasks {
            task.abort();
        }
        let _ = running.stop(STOP_TIMEOUT).await;
        return Err(PodRuntimeError::GuestFailed(format!("{stage:?}")));
    }
    if let Err(error) = mark_ready(&paths.run_directory) {
        running.log_boot_diagnostics("mark-ready");
        for task in published_tasks {
            task.abort();
        }
        let _ = running.stop(STOP_TIMEOUT).await;
        return Err(error.into());
    }
    running.clear_boot_diagnostics();
    eprintln!(
        "confidential runtime: SEV-SNP guest is ready after {} ms (workspace_mode={workspace_mode})",
        started.elapsed().as_millis(),
    );

    tokio::pin!(stop);
    let mut poll = tokio::time::interval(EXIT_POLL);
    let mut token_poll = tokio::time::interval(CONFIDENTIAL_TOKEN_REFRESH_POLL);
    let mut exit_result = Ok(());
    loop {
        tokio::select! {
            () = &mut stop => {
                eprintln!("confidential runtime: Pod stopping; powering off SEV-SNP guest");
                break;
            }
            _ = poll.tick() => {
                if let Some(status) = running.try_wait_vmm()? {
                    if !status.success() {
                        exit_result = Err(PodRuntimeError::Runner(RunnerError::ExitedDuringStart));
                    }
                    break;
                }
                if running.network_worker_exited()? {
                    exit_result = Err(PodRuntimeError::Runner(RunnerError::ExitedDuringStart));
                    break;
                }
            }
            _ = token_poll.tick(), if workspace_mode => {
                if let Ok(fresh) = hosted::read_confidential_tokens(&paths.hosted, settings.egress_mode)
                    && last_tokens.as_ref() != Some(&fresh)
                {
                    if let Err(error) = running
                        .send_hosted_with_timeout(
                            &codewire_vmm_guest_probe::hosted_control::HostedMessage::Tokens(
                                fresh.clone(),
                            ),
                            Duration::from_secs(15),
                        )
                        .await
                    {
                        eprintln!("confidential runtime: token refresh failed: {error}");
                    } else {
                        last_tokens = Some(fresh);
                    }
                }
            }
        }
    }

    for task in published_tasks {
        task.abort();
    }
    clear_ready(&paths.run_directory);
    let stop_result = running.stop(STOP_TIMEOUT).await;
    exit_result?;
    stop_result?;
    Ok(())
}

/// Build-time entrypoint for `images/pod-runtime/Dockerfile`: pre-bakes the
/// sealed read-only `cw-runtime` ext4 catalog beside `cw-runtime.lock.json`.
pub fn prepare_pod_runtime_catalog() -> Result<String, PodRuntimeError> {
    prepare_baked_catalog(&PodPaths::default())
}

/// Host-only helper (`cw __pod-runtime-stage-ram-blob-grant`) invoked by
/// orchestration over Kubernetes `pods/exec` right before SIGTERM hibernate on
/// a raw Block PVC Pod (#8320): validates the one-shot upload grant JSON read
/// from stdin and writes it atomically (`0600`, `O_NOFOLLOW`) to
/// `/codewire/run/ram-blob-upload.json` (or `CODEWIRE_RAM_BLOB_UPLOAD_GRANT_FILE`).
pub fn stage_pod_runtime_ram_blob_upload_grant() -> Result<(), ram_blob::RamBlobError> {
    let paths = PodPaths::default();
    let grant_path = std::env::var_os(ram_blob::RAM_BLOB_UPLOAD_GRANT_FILE_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            paths
                .run_directory
                .join(ram_blob::RAM_BLOB_UPLOAD_GRANT_FILE_NAME)
        });
    ram_blob::stage_upload_grant_from_reader(io::stdin().lock(), &grant_path)
}

/// Host-only helper (`cw __pod-runtime-stage-live-migration-receive`) invoked
/// by orchestration over Kubernetes `pods/exec` to deliver the one-shot target
/// ephemeral mTLS bundle into `/codewire/run/live-migration-receive.json`
/// (`0600`, `O_NOFOLLOW`, #8023).
pub fn stage_pod_runtime_live_migration_receive() -> Result<(), live_migration::LiveMigrationError>
{
    let paths = PodPaths::default();
    let target_path = std::env::var_os(live_migration::LIVE_MIGRATION_RECEIVE_FILE_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            paths
                .run_directory
                .join(live_migration::LIVE_MIGRATION_RECEIVE_FILE_NAME)
        });
    live_migration::stage_receive_from_reader(io::stdin().lock(), &target_path)
}

/// Host-only helper (`cw __pod-runtime-stage-live-migration-send`) invoked by
/// orchestration over Kubernetes `pods/exec` to trigger a source-side Cloud
/// Hypervisor live migration via `/codewire/run/live-migration-send.json`
/// (`0600`, `O_NOFOLLOW`, #8023).
pub fn stage_pod_runtime_live_migration_send() -> Result<(), live_migration::LiveMigrationError> {
    let paths = PodPaths::default();
    let target_path = std::env::var_os(live_migration::LIVE_MIGRATION_SEND_FILE_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            paths
                .run_directory
                .join(live_migration::LIVE_MIGRATION_SEND_FILE_NAME)
        });
    live_migration::stage_send_from_reader(io::stdin().lock(), &target_path)
}

/// Per-phase millisecond timings collected across a `standard` Pod boot (#5602).
struct BootTimings {
    started: std::time::Instant,
    runner_ms: u128,
    image_ms: u128,
    cw_runtime_ms: u128,
    request_ms: u128,
}

/// Boots the VM described by `settings` and runs it until `stop` resolves
/// or the VM ends.
pub async fn run(
    settings: &PodSettings,
    paths: &PodPaths,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), PodRuntimeError> {
    run_with_tailnet(settings, paths, None, stop).await
}

/// [`run`] with an optional host-terminated tailnet launcher.
pub async fn run_with_tailnet(
    settings: &PodSettings,
    paths: &PodPaths,
    tailnet: Option<Arc<dyn HostTailnetLauncher>>,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), PodRuntimeError> {
    let started = std::time::Instant::now();
    // Bind Pod 0.0.0.0:31000 exclusively once at startup and hold the socket
    // for the Pod's entire lifetime (across cold boot, restore fallback, and
    // reconnects) so no other process in the Pod netns can bind or shadow it.
    let tailnet_udp_socket = match &tailnet {
        Some(_) => Some(tailnet::bind_exclusive_tailnet_udp()?),
        None => None,
    };
    let host_tailnet =
        tailnet
            .as_ref()
            .zip(tailnet_udp_socket.as_ref())
            .map(|(launcher, udp_socket)| tailnet::HostTailnetRuntime {
                launcher,
                udp_socket,
            });
    let engine_root = ensure_private_dir(&paths.state_volume.join("runtime"))?;
    let phase = std::time::Instant::now();
    let runner = CloudHypervisorRunner::new(RunnerConfig {
        state_root: engine_root.clone(),
        artifact_root: paths.artifact_root.clone(),
        artifact_lock: paths.artifact_lock.clone(),
    })
    .await?;
    let runner_ms = phase.elapsed().as_millis();
    let phase = std::time::Instant::now();
    let (cw_runtime_root, catalog) =
        baked_catalog::resolve_cw_runtime(&engine_root, &paths.cw_runtime_lock)?;
    let runner = runner.with_cw_runtime_root(cw_runtime_root)?;
    let cw_runtime_ms = phase.elapsed().as_millis();
    tokio::pin!(stop);

    let phase = std::time::Instant::now();
    let image = match &settings.image_source {
        PodImageSource::ImageDisk {
            image_disk_id,
            build_id,
        } => admit_published_image(settings, paths, image_disk_id, build_id)?,
        PodImageSource::OciPull => {
            let custom = oci_pull::ensure_custom_image_disk(
                &runner,
                &engine_root,
                settings,
                paths,
                &catalog,
                stop.as_mut(),
            )
            .await?;
            let admitted = oci_pull::admit_custom_image(settings, custom)?;
            if settings.oci_pull_only {
                oci_pull::sync_custom_image_disk(&engine_root)?;
                eprintln!(
                    "standard runtime: OCI pull-only cache build complete in {} ms (build_id={})",
                    phase.elapsed().as_millis(),
                    admitted.build_id_hex()
                );
                return Ok(());
            }
            admitted
        }
    };
    let image_ms = phase.elapsed().as_millis();

    let storage_generation = storage_generation_for_image(&image)?;

    if settings.vm_state == VmState::ReceiveMigration {
        return live_migration::receive_and_wait(
            &runner,
            &engine_root,
            settings,
            &image,
            catalog,
            paths,
            BootTimings {
                started,
                runner_ms,
                image_ms,
                cw_runtime_ms,
                request_ms: 0,
            },
            host_tailnet.as_ref(),
            stop.as_mut(),
        )
        .await;
    }

    if let Some(result) = try_restore_pending(
        RestoreAttempt {
            runner: &runner,
            engine_root: &engine_root,
            settings,
            image: &image,
            storage_generation: &storage_generation,
            catalog: &catalog,
            paths,
            timings: BootTimings {
                started,
                runner_ms,
                image_ms,
                cw_runtime_ms,
                request_ms: 0,
            },
            host_tailnet: host_tailnet.as_ref(),
        },
        stop.as_mut(),
    )
    .await
    {
        return result;
    }

    let phase = std::time::Instant::now();
    if settings.workspace_block_device.is_none() {
        admit_vm_state(&engine_root, settings.vm_state)?;
        let volume = rustix::fs::statvfs(&engine_root).map_err(io::Error::from)?;
        disks_fit(settings, volume.f_blocks.saturating_mul(volume.f_frsize))?;
        let disk_layout = detect_hosted_disk_layout(&engine_root, POD_VM_ID)?;
        match disk_layout {
            HostedVolumeLayout::Unified => {
                runner
                    .grow_hosted_disks(POD_VM_ID, settings.unified_disk_bytes(), None, None)
                    .await?;
            }
            HostedVolumeLayout::Legacy => {
                runner
                    .grow_hosted_disks(
                        POD_VM_ID,
                        settings.state_disk_bytes,
                        settings.docker_disk_bytes,
                        Some((&storage_generation, settings.root_disk_bytes)),
                    )
                    .await?;
            }
        }
    }
    let request = boot_request(
        settings,
        paths,
        &engine_root,
        &image,
        catalog,
        None,
        host_tailnet.is_some(),
    )?;
    let request_ms = phase.elapsed().as_millis();
    let timings = BootTimings {
        started,
        runner_ms,
        image_ms,
        cw_runtime_ms,
        request_ms,
    };
    boot_and_wait(
        &runner,
        &engine_root,
        request,
        settings,
        &image,
        paths,
        timings,
        host_tailnet.as_ref(),
        stop,
    )
    .await
}

/// The admitted workspace image disk for Phase 2 boot: either a pre-built
/// published dm-verity disk (`/image`) or a sealed per-sandbox custom disk
/// pulled by Phase 1 (`/state/runtime/image-disks/custom`).
enum AdmittedImage {
    Published {
        architecture: SetupArchitecture,
        manifest_sha256: Sha256Value,
        image_disk_id: String,
        build_id_hex: String,
        build_id: BuildId,
        config_json: Vec<u8>,
        project_json: Vec<u8>,
    },
    Custom {
        directory: PathBuf,
        build_id_hex: String,
        build_id: BuildId,
        project_json: Vec<u8>,
    },
}

impl AdmittedImage {
    fn image_disk_id(&self) -> &str {
        match self {
            Self::Published { image_disk_id, .. } => image_disk_id,
            Self::Custom { .. } => CUSTOM_IMAGE_DISK_ID_SENTINEL,
        }
    }

    fn build_id_hex(&self) -> &str {
        match self {
            Self::Published { build_id_hex, .. } | Self::Custom { build_id_hex, .. } => {
                build_id_hex
            }
        }
    }

    fn attachment(&self, published_dir: &Path) -> ImageDiskAttachment {
        match self {
            Self::Published {
                image_disk_id,
                build_id_hex,
                ..
            } => ImageDiskAttachment::Published {
                directory: published_dir.to_owned(),
                image_disk_id: image_disk_id.clone(),
                build_id: build_id_hex.clone(),
            },
            Self::Custom {
                directory,
                build_id_hex,
                ..
            } => ImageDiskAttachment::Custom {
                directory: directory.clone(),
                build_id: build_id_hex.clone(),
            },
        }
    }
}

fn admit_published_image(
    settings: &PodSettings,
    paths: &PodPaths,
    image_disk_id: &str,
    build_id_hex: &str,
) -> Result<AdmittedImage, PodRuntimeError> {
    let disk = admit_published(&paths.image_disk, image_disk_id, build_id_hex)?;
    let architecture = match disk.record.architecture.as_str() {
        "amd64" => SetupArchitecture::Amd64,
        "arm64" => SetupArchitecture::Arm64,
        _ => return Err(PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_ID")),
    };
    let manifest_sha256 = Sha256Value::parse_hex(&disk.record.manifest_sha256)
        .map_err(|_| PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_ID"))?;
    // The image the project names is the one the disk was built from.
    let named = workspace_image_manifest(&settings.workspace_image)
        .ok_or(PodRuntimeError::ImageMismatch)?;
    if named != disk.record.manifest_sha256
        && !index_selects(&paths.image_disk, named, &disk.record)?
    {
        return Err(PodRuntimeError::ImageMismatch);
    }
    let build_id = build_id_bytes(build_id_hex)
        .ok_or(PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_BUILD_ID"))?;
    let config_json = read_bounded(
        &paths.image_disk.join(IMAGE_CONFIG_NAME),
        MAX_SETUP_CONFIG_BYTES,
    )
    .map_err(|_| PodRuntimeError::ImageConfig)?;
    let project_json = ProjectSpec {
        image: settings.workspace_image.clone(),
        ..ProjectSpec::default()
    }
    .canonical_json()
    .map_err(|_| PodRuntimeError::Setting("CODEWIRE_WORKSPACE_IMAGE"))?;
    Ok(AdmittedImage::Published {
        architecture,
        manifest_sha256,
        image_disk_id: image_disk_id.to_owned(),
        build_id_hex: build_id_hex.to_owned(),
        build_id,
        config_json,
        project_json,
    })
}

fn host_setup_architecture() -> SetupArchitecture {
    if cfg!(target_arch = "aarch64") {
        SetupArchitecture::Arm64
    } else {
        SetupArchitecture::Amd64
    }
}

/// Under `existing` the sandbox's state disk must already be on its volume:
/// a missing one means the volume lost the sandbox's work, and the boot fails
/// rather than starting the sandbox empty. Any other error reading it is that
/// error, not a lost disk.
fn admit_vm_state(engine_root: &Path, vm_state: VmState) -> Result<(), PodRuntimeError> {
    if vm_state == VmState::Existing {
        match fs::symlink_metadata(crate::state::state_disk_path(engine_root, POD_VM_ID)) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(PodRuntimeError::StateDiskMissing);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn storage_generation_for_image(image: &AdmittedImage) -> Result<String, PodRuntimeError> {
    match image {
        AdmittedImage::Published {
            project_json,
            image_disk_id,
            build_id,
            ..
        } => Ok(codewire_vmm_guest_probe::image_disk::image_root_generation(
            Sha256Value::calculate(project_json),
            Sha256Value::parse_hex(image_disk_id)
                .map_err(|_| PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_ID"))?,
            *build_id,
        )
        .to_string()),
        AdmittedImage::Custom {
            project_json,
            build_id,
            ..
        } => Ok(
            codewire_vmm_guest_probe::image_disk::custom_image_root_generation(
                Sha256Value::calculate(project_json),
                host_setup_architecture(),
                *build_id,
            )
            .to_string(),
        ),
    }
}

/// Host-side disk layout detected on a `standard` Sandbox's PVC (#7265).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostedVolumeLayout {
    /// New or existing unified 1-disk volume (`state.raw` only; no `root.raw`
    /// and no `docker.raw`).
    Unified,
    /// Pre-existing legacy 3-disk volume (`state.raw` + `root.raw` + optional
    /// `docker.raw`).
    Legacy,
}

impl HostedVolumeLayout {
    pub(super) const fn is_unified(self) -> bool {
        matches!(self, Self::Unified)
    }
}

/// Detects whether `engine_root` holds a legacy 3-disk `standard` VM volume or
/// a new/existing unified 1-disk volume (#7265).
///
/// Detection is strictly deterministic and fail-closed:
/// - Any presence of `disks/docker.raw` or any `generations/<gen>/root.raw`
///   marks legacy disk files on the volume.
/// - If `state.json` exists and records `unified_disk = true` while legacy disk
///   files are also present, fails closed with [`PodRuntimeError::ConflictingDiskLayout`].
/// - Otherwise `state.json` (`unified_disk`) or the presence of legacy disk
///   files decides; a brand-new volume (no `state.json`, no legacy disk files)
///   selects [`HostedVolumeLayout::Unified`].
pub(super) fn detect_hosted_disk_layout(
    engine_root: &Path,
    vm_id: Uuid,
) -> Result<HostedVolumeLayout, PodRuntimeError> {
    let vm_dir = engine_root.join("vms").join(vm_id.to_string());
    let has_docker_disk = match fs::symlink_metadata(vm_dir.join("disks").join("docker.raw")) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PodRuntimeError::ConflictingDiskLayout);
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let has_root_disk = any_legacy_root_disk_present(&vm_dir.join("generations"))?;
    let has_legacy_disks = has_docker_disk || has_root_disk;

    let state_file = vm_dir.join("state.json");
    let persisted = match fs::symlink_metadata(&state_file) {
        Ok(_) => Some(crate::state::PersistedVmState::read(&state_file)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };

    match (persisted, has_legacy_disks) {
        (Some(state), true) if state.unified_disk => Err(PodRuntimeError::ConflictingDiskLayout),
        (Some(state), false) if state.unified_disk => Ok(HostedVolumeLayout::Unified),
        (Some(_), _) => Ok(HostedVolumeLayout::Legacy),
        (None, true) => Ok(HostedVolumeLayout::Legacy),
        (None, false) => Ok(HostedVolumeLayout::Unified),
    }
}

fn any_legacy_root_disk_present(generations_dir: &Path) -> Result<bool, PodRuntimeError> {
    let entries = match fs::symlink_metadata(generations_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(PodRuntimeError::ConflictingDiskLayout);
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(PodRuntimeError::ConflictingDiskLayout);
        }
        Ok(_) => fs::read_dir(generations_dir)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(PodRuntimeError::ConflictingDiskLayout);
        }
        if !meta.file_type().is_dir() {
            continue;
        }
        match fs::symlink_metadata(path.join("root.raw")) {
            Ok(root_meta) if root_meta.file_type().is_symlink() => {
                return Err(PodRuntimeError::ConflictingDiskLayout);
            }
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

/// The VM's disks on the sandbox's volume, its one-boot setup pack on a new
/// root, and the runner's request for this boot. When `checkpoint` is `Some`,
/// builds a hibernate-restore request (no setup pack; existing disks).
fn boot_request(
    settings: &PodSettings,
    paths: &PodPaths,
    engine_root: &Path,
    image: &AdmittedImage,
    cw_runtime_catalog_generation: String,
    checkpoint: Option<crate::runner::RestoreBoot>,
    host_tailnet_enabled: bool,
) -> Result<CreateVmRequest, PodRuntimeError> {
    let storage_generation = storage_generation_for_image(image)?;
    let (disk_layout, state_disk_bytes, root_disk_bytes, root_created, docker_disk_bytes) =
        if let Some(block_device) = &settings.workspace_block_device {
            let must_exist = matches!(
                settings.vm_state,
                VmState::Existing | VmState::ReceiveMigration
            );
            let device_bytes =
                ensure_block_state_disk(engine_root, POD_VM_ID, block_device, must_exist).map_err(
                    |err| match err {
                        crate::workspace::WorkspaceError::State(
                            crate::state::StateError::InvalidExt4(_),
                        ) if must_exist => PodRuntimeError::StateDiskMissing,
                        other => PodRuntimeError::Workspace(other),
                    },
                )?;
            let aligned_bytes = (device_bytes / (1024 * 1024)) * (1024 * 1024);
            let created = settings.vm_state == VmState::New
                && ensure_unified_root_generation(engine_root, POD_VM_ID, &storage_generation)?;
            (
                HostedVolumeLayout::Unified,
                aligned_bytes,
                0,
                created,
                settings.docker_disk_bytes,
            )
        } else {
            admit_vm_state(engine_root, settings.vm_state)?;
            // The disks are sparse files on the sandbox's volume, so their sizes must
            // fit it, or the guest could fill the volume under them.
            let volume = rustix::fs::statvfs(engine_root).map_err(io::Error::from)?;
            disks_fit(settings, volume.f_blocks.saturating_mul(volume.f_frsize))?;
            let disk_layout = detect_hosted_disk_layout(engine_root, POD_VM_ID)?;
            let (state_bytes, root_bytes, created) = match disk_layout {
                HostedVolumeLayout::Unified => {
                    let unified_bytes = settings.unified_disk_bytes();
                    ensure_empty_state_disk(engine_root, POD_VM_ID, unified_bytes)?;
                    let created = ensure_unified_root_generation(
                        engine_root,
                        POD_VM_ID,
                        &storage_generation,
                    )?;
                    (unified_bytes, 0, created)
                }
                HostedVolumeLayout::Legacy => {
                    ensure_empty_state_disk(engine_root, POD_VM_ID, settings.state_disk_bytes)?;
                    if let Some(bytes) = settings.docker_disk_bytes {
                        crate::workspace::ensure_docker_data_disk(engine_root, POD_VM_ID, bytes)?;
                    }
                    // The root disk is named by the build it sits on, so a new image build
                    // starts a new root over it.
                    let root = ensure_empty_root_generation(
                        engine_root,
                        POD_VM_ID,
                        &storage_generation,
                        settings.root_disk_bytes,
                    )?;
                    (
                        settings.state_disk_bytes,
                        settings.root_disk_bytes,
                        root.created,
                    )
                }
            };
            (
                disk_layout,
                state_bytes,
                root_bytes,
                created,
                settings.docker_disk_bytes,
            )
        };
    let setup = if root_created && checkpoint.is_none() {
        let pack = match image {
            AdmittedImage::Published {
                project_json,
                config_json,
                manifest_sha256,
                architecture,
                build_id,
                ..
            } => ensure_published_setup_pack(
                engine_root,
                POD_VM_ID,
                PublishedSetupRequest {
                    project_json,
                    storage_generation: &storage_generation,
                    config_json,
                    manifest_sha256: *manifest_sha256,
                    architecture: *architecture,
                    build_id: *build_id,
                },
            )?,
            AdmittedImage::Custom {
                project_json,
                build_id,
                ..
            } => ensure_custom_disk_setup_pack(
                engine_root,
                POD_VM_ID,
                CustomDiskSetupRequest {
                    project_json,
                    storage_generation: &storage_generation,
                    architecture: host_setup_architecture(),
                    build_id: *build_id,
                },
            )?,
        };
        Some(
            SetupBinding::new(
                pack.header.total_bytes,
                pack.header.root_generation,
                pack.header_sha256,
            )
            .map_err(|_| {
                PodRuntimeError::SetupPack(crate::setup_pack::SetupPackError::InvalidPack)
            })?,
        )
    } else {
        None
    };
    let min_previous_generation = checkpoint
        .as_ref()
        .map_or(0, |restore| restore.source_generation);
    Ok(CreateVmRequest {
        vm_id: POD_VM_ID,
        generation: next_generation_after(engine_root, min_previous_generation)?,
        vsock_cid: vsock_cid(POD_VM_ID),
        daemon_vsock_port: DAEMON_VSOCK_PORT,
        state_disk_bytes,
        docker_disk_bytes,
        root_generation: storage_generation,
        root_disk_bytes,
        unified_disk: disk_layout.is_unified(),
        state_disk_block_device: settings.workspace_block_device.clone(),
        extra_volumes: Vec::new(),
        erofs_layer_disks: Vec::new(),
        vcpus: settings.vcpus,
        memory_mib: settings.memory_mib,
        setup,
        // The Pod's ports reach the guest through its own ingress, not the
        // runner's host ports (see `hosted::open_published_ports`).
        host_ports: Vec::new(),
        mesh: None,
        direct_shares: Vec::new(),
        skill_snapshot_sha256: None,
        environment_projection_sha256: None,
        managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
        cw_runtime_catalog_generation: Some(cw_runtime_catalog_generation),
        cw_runtime_moved_from_generation: None,
        image_disk: Some(image.attachment(&paths.image_disk)),
        // Closed at the host end in both modes, with the platform peers alone
        // open (cw-security, #5602); in broker mode `cw-egress` is one of them.
        network_policy: CompiledPolicy::locked_with_platform_peers(&settings.platform_peers)?,
        // When `pod-runtime` terminates the tailnet on the host side, never
        // expose a raw UDP `:31000` bridge into the guest VM.
        udp_peers: if host_tailnet_enabled {
            Vec::new()
        } else {
            settings.udp_peers.clone()
        },
        intercepts: InterceptSet::default(),
        credential_placeholders: Default::default(),
        sandbox_server_url: None,
        bound_secrets: Default::default(),
        checkpoint,
        nested_kvm: false,
    })
}

enum RestoreOutcome {
    Finished(Result<(), PodRuntimeError>),
    Fallback(hibernate::FallbackReason),
}

enum RebindWaitOutcome {
    Rebound,
    Stopped,
    Failed(&'static str),
}

struct RestoreAttempt<'a> {
    runner: &'a CloudHypervisorRunner,
    engine_root: &'a Path,
    settings: &'a PodSettings,
    image: &'a AdmittedImage,
    storage_generation: &'a str,
    catalog: &'a str,
    paths: &'a PodPaths,
    timings: BootTimings,
    host_tailnet: Option<&'a tailnet::HostTailnetRuntime<'a>>,
}

/// Attempts to admit and restore a pending hibernate or live-snapshot
/// checkpoint when `settings.restore_generation` is set. Returns `Some(result)`
/// if the Pod ran to completion (or exited with an error) under restore, or
/// `None` when cold boot should proceed (including after clean fallback).
async fn try_restore_pending(
    mut attempt: RestoreAttempt<'_>,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Option<Result<(), PodRuntimeError>> {
    let Some(expected_gen) = attempt.settings.restore_generation else {
        // Cold boot: remove any leftover hibernate or snapshot checkpoint files.
        snapshot_checkpoint::clear_all_restore_artifacts(attempt.engine_root);
        return None;
    };
    // Raw Block PVCs store hibernate RAM off-disk in encrypted Cloudflare R2
    // (#8023, Guardrail #4). Download and decrypt the single-object bundle into
    // /state/runtime before `admit_pending_restore` runs.
    if attempt.settings.workspace_block_device.is_some() {
        match ram_blob::RamBlobDownloadGrant::from_env() {
            Ok(Some(grant)) => {
                if let Err(error) =
                    ram_blob::download_hibernate_bundle(attempt.engine_root, &grant).await
                {
                    eprintln!(
                        "standard runtime: encrypted R2 RAM blob restore download failed: {error}"
                    );
                    snapshot_checkpoint::clear_all_restore_artifacts(attempt.engine_root);
                }
            }
            Ok(None) => {}
            Err(error) => {
                eprintln!(
                    "standard runtime: invalid R2 RAM blob download grant configuration: {error}"
                );
                snapshot_checkpoint::clear_all_restore_artifacts(attempt.engine_root);
            }
        }
    }
    let vmm_sha = attempt.runner.vmm_identity().1;
    let snapshot_checkpoint::AdmittedPendingRestore {
        kind: restore_kind,
        record,
        state_bytes,
    } = match snapshot_checkpoint::admit_pending_restore_with_state_bytes(
        attempt.engine_root,
        attempt.settings,
        snapshot_checkpoint::RestoreAdmission {
            image_disk_id: attempt.image.image_disk_id(),
            build_id: attempt.image.build_id_hex(),
            root_generation: attempt.storage_generation,
            expected_generation: expected_gen,
            current_vmm_sha256: &vmm_sha,
        },
    ) {
        Ok(admitted) => admitted,
        Err((restore_kind, reason)) => {
            snapshot_checkpoint::clear_all_restore_artifacts(attempt.engine_root);
            eprintln!(
                "{}",
                restore_kind.format_fallback_line(expected_gen, reason)
            );
            return None;
        }
    };
    let phase = std::time::Instant::now();
    let restore_request = match boot_request(
        attempt.settings,
        attempt.paths,
        attempt.engine_root,
        attempt.image,
        attempt.catalog.to_owned(),
        Some(record.to_admitted_restore_boot(state_bytes)),
        attempt.host_tailnet.is_some(),
    ) {
        Ok(request) => request,
        Err(error) => return Some(Err(error)),
    };
    attempt.timings.request_ms = phase.elapsed().as_millis();
    match restore_and_wait(
        attempt.runner,
        attempt.engine_root,
        restore_request,
        restore_kind,
        expected_gen,
        attempt.settings,
        attempt.image,
        attempt.paths,
        attempt.timings,
        attempt.host_tailnet,
        stop.as_mut(),
    )
    .await
    {
        RestoreOutcome::Finished(result) => Some(result),
        RestoreOutcome::Fallback(reason) => {
            snapshot_checkpoint::clear_all_restore_artifacts(attempt.engine_root);
            eprintln!(
                "{}",
                restore_kind.format_fallback_line(expected_gen, reason)
            );
            None
        }
    }
}

async fn wait_for_rebind_signal(
    hibernate_control: &hibernate::HibernateControl,
    running: &mut crate::runner::RunningVm,
    stop: &mut std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> RebindWaitOutcome {
    let rebind_deadline = tokio::time::Instant::now() + REBIND_TIMEOUT;
    loop {
        tokio::select! {
            () = hibernate_control.wait_for_rebind() => return RebindWaitOutcome::Rebound,
            () = stop.as_mut() => return RebindWaitOutcome::Stopped,
            () = tokio::time::sleep_until(rebind_deadline) => {
                return RebindWaitOutcome::Failed("timed out waiting for restored daemon re-bind");
            }
            () = tokio::time::sleep(EXIT_POLL) => {
                match running.try_exit() {
                    Ok(ExitClass::StillRunning) => {}
                    Ok(exit) => {
                        eprintln!("standard runtime: restored VM exited before re-bind: {exit:?}");
                        return RebindWaitOutcome::Failed("restored VM exited before re-bind");
                    }
                    Err(error) => {
                        eprintln!("standard runtime: restored VM exit poll failed: {error}");
                        return RebindWaitOutcome::Failed("restored VM exit poll failed");
                    }
                }
            }
        }
    }
}

/// Attempts to restore a hibernated or live-snapshot-checkpointed VM
/// (`docs/dev/SANDBOX-SLEEP.md`, #6647, #7242):
/// 1. Starts VMM from `checkpoints/in`, delivers `RestoreSettings` + `Tokens`
///    while `/workload` is frozen, then thaws `/workload`.
/// 2. Keeps Pod TCP ports `7777` & `2222` closed and `daemon/ready` absent
///    until the restored daemon signals `rebind-ok\n` over vsock `7784`.
/// 3. On `rebind-ok\n`, deletes the memory file & metadata, opens `7777` and
///    `2222`, marks Ready, emits the matching host restore record, and enters
///    the steady-state run loop.
/// 4. On any restore or re-bind failure, terminates the VMM cleanly and
///    returns `RestoreOutcome::Fallback` so the caller cold-boots from disks.
#[allow(clippy::too_many_arguments)]
async fn restore_and_wait(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    request: CreateVmRequest,
    restore_kind: snapshot_checkpoint::RestoreKind,
    restore_generation: u64,
    settings: &PodSettings,
    image: &AdmittedImage,
    paths: &PodPaths,
    timings: BootTimings,
    host_tailnet: Option<&tailnet::HostTailnetRuntime<'_>>,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> RestoreOutcome {
    eprintln!(
        "standard runtime: restoring {} VM (generation {restore_generation}) over image disk {} (build {})",
        restore_kind.label(),
        image.image_disk_id(),
        image.build_id_hex()
    );
    let hosted_settings = match hosted::read_settings(
        |name| std::env::var(name).ok(),
        &paths.hosted,
        host_tailnet.is_some(),
    ) {
        Ok(settings) => settings,
        Err(error) => return RestoreOutcome::Finished(Err(error)),
    };
    let tokens = match hosted::read_tokens(&paths.hosted, settings.egress_mode) {
        Ok(tokens) => tokens,
        Err(error) => return RestoreOutcome::Finished(Err(error)),
    };
    let booting = std::time::Instant::now();
    let prepare_started = std::time::Instant::now();
    let prepared = match runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!(
                "standard runtime: {} restore prepare failed: {error}",
                restore_kind.label()
            );
            return RestoreOutcome::Fallback(hibernate::FallbackReason::RestoreFailed);
        }
    };
    let prepare_ms = prepare_started.elapsed().as_millis();
    let vmm_restore_started = std::time::Instant::now();
    let mut running = match runner
        .start_hosted_restored(prepared, hosted_settings, tokens.clone())
        .await
    {
        Ok(running) => running,
        Err(error) => {
            eprintln!(
                "standard runtime: {} restore start failed: {error}",
                restore_kind.label()
            );
            return RestoreOutcome::Fallback(hibernate::FallbackReason::RestoreFailed);
        }
    };
    let vmm_restore_ms = vmm_restore_started.elapsed().as_millis();
    let vmm_sha = runner.vmm_identity().1;
    let suspender = Arc::new(
        suspend::Suspender::new(
            running.suspend_control(vmm_sha.clone()),
            running.generation(),
            tokens,
            {
                let hosted = paths.hosted.clone();
                let mode = settings.egress_mode;
                Box::new(move || hosted::read_tokens(&hosted, mode))
            },
            Box::new(|record| eprintln!("{}", record.line())),
        )
        .with_snapshot_capture(snapshot_capture_context(
            engine_root,
            &paths.run_directory,
            settings,
            image,
            vmm_sha,
        )),
    );
    let hibernate_control = Arc::new(hibernate::HibernateControl::awaiting_rebind());
    let executable = match std::env::current_exe().and_then(fs::canonicalize) {
        Ok(path) => path,
        Err(error) => {
            let _ = running.stop_discarding_guest_state().await;
            return RestoreOutcome::Finished(Err(error.into()));
        }
    };
    let bound_notify = host_tailnet.map(|_| Arc::new(tokio::sync::Notify::new()));
    let suspend_preface = match running
        .vsock_relay_preface(codewire_vmm_guest_probe::hosted_control::HOSTED_SUSPEND_VSOCK_PORT)
    {
        Ok(preface) => preface,
        Err(error) => {
            eprintln!("standard runtime: restored VM suspend preface failed: {error}");
            let _ = running.stop_discarding_guest_state().await;
            return RestoreOutcome::Fallback(hibernate::FallbackReason::RestoreFailed);
        }
    };
    let control_tasks = match hosted::open_control_channels(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        Arc::clone(&hibernate_control),
        bound_notify.clone(),
        suspend_preface,
    ) {
        Ok(tasks) => tasks,
        Err(error) => {
            eprintln!("standard runtime: restored VM control channels failed: {error}");
            let _ = running.stop_discarding_guest_state().await;
            return RestoreOutcome::Fallback(hibernate::FallbackReason::RestoreFailed);
        }
    };
    if let Err(error) = running
        .start_network_worker(&executable, BOOT_TIMEOUT)
        .await
    {
        eprintln!("standard runtime: restored VM network worker failed: {error}");
        for task in control_tasks {
            task.abort();
        }
        let _ = running.stop_discarding_guest_state().await;
        return RestoreOutcome::Fallback(hibernate::FallbackReason::RestoreFailed);
    }

    // Wait for `rebind-ok\n` while keeping Pod ports 7777 & 2222 closed.
    let rebind_started = std::time::Instant::now();
    match wait_for_rebind_signal(&hibernate_control, &mut running, &mut stop).await {
        RebindWaitOutcome::Rebound => {}
        RebindWaitOutcome::Stopped => {
            for task in control_tasks {
                task.abort();
            }
            let _ = running.stop_discarding_guest_state().await;
            return RestoreOutcome::Finished(Ok(()));
        }
        RebindWaitOutcome::Failed(reason) => {
            eprintln!("standard runtime: {reason}; falling back to cold boot");
            for task in control_tasks {
                task.abort();
            }
            let _ = running.stop_discarding_guest_state().await;
            return RestoreOutcome::Fallback(hibernate::FallbackReason::RebindFailed);
        }
    }
    let rebind_ms = rebind_started.elapsed().as_millis();

    // Re-bind succeeded: delete restore metadata synchronously BEFORE opening
    // ports and marking Ready (`docs/dev/SANDBOX-SLEEP.md`, "After a restore"),
    // then unlink the multi-GiB `checkpoints/in/memory-ranges` tree on a
    // tracked background task right after `mark_ready` so LINSTOR discard
    // latency stays off restore TTI (#7140).
    snapshot_checkpoint::clear_restore_metadata(engine_root);
    let published_tasks = match hosted::open_published_ports(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        bound_notify.clone(),
    )
    .await
    {
        Ok(tasks) => tasks,
        Err(error) => {
            for task in control_tasks {
                task.abort();
            }
            let _ = running.stop().await;
            return RestoreOutcome::Finished(Err(error));
        }
    };
    if let Err(error) = mark_ready(&paths.run_directory) {
        for task in control_tasks.into_iter().chain(published_tasks) {
            task.abort();
        }
        let _ = running.stop().await;
        return RestoreOutcome::Finished(Err(error.into()));
    }
    suspender
        .spawn_restore_checkpoint_cleanup(engine_root.to_path_buf())
        .await;
    let api_proxy_preface = running
        .vsock_relay_preface(codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT)
        .map_err(PodRuntimeError::from);
    let api_proxy_preface = match api_proxy_preface {
        Ok(preface) => preface,
        Err(error) => {
            for task in control_tasks.into_iter().chain(published_tasks) {
                task.abort();
            }
            let _ = running.stop().await;
            return RestoreOutcome::Finished(Err(error));
        }
    };
    let host_tailnet_guard = host_tailnet.zip(bound_notify).map(|(runtime, notify)| {
        // The restored daemon already signalled `rebind-ok\n`, so the host
        // tailnet can immediately query the post-restore binding and grant.
        notify.notify_one();
        tailnet::HostTailnetGuard::spawn(
            runtime,
            &running.paths().vsock_socket,
            &paths.hosted,
            Arc::clone(&suspender),
            notify,
            api_proxy_preface,
        )
    });
    eprintln!("{}", restore_kind.format_restored_line(restore_generation));
    eprintln!(
        "standard runtime: restored VM is serving after {} ms (prepare_ms={prepare_ms}, vmm_restore_ms={vmm_restore_ms}, rebind_ms={rebind_ms}, total_ms={})",
        booting.elapsed().as_millis(),
        timings.started.elapsed().as_millis(),
    );

    let result = run_until_stop(
        runner,
        engine_root,
        running,
        suspender,
        hibernate_control,
        control_tasks,
        published_tasks,
        host_tailnet_guard,
        settings,
        image,
        paths,
        stop,
    )
    .await;
    RestoreOutcome::Finished(result)
}

/// Boots the VM, reports it ready, and runs it until `stop` resolves or the
/// VM ends; only a guest shutdown (or a clean hibernate on SIGTERM) is a clean end.
#[allow(clippy::too_many_arguments)]
async fn boot_and_wait(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    request: CreateVmRequest,
    settings: &PodSettings,
    image: &AdmittedImage,
    paths: &PodPaths,
    timings: BootTimings,
    host_tailnet: Option<&tailnet::HostTailnetRuntime<'_>>,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), PodRuntimeError> {
    eprintln!(
        "standard runtime: booting the VM over image disk {} (build {})",
        image.image_disk_id(),
        image.build_id_hex()
    );
    // Read before the boot, so a Pod missing its settings fails at once.
    let hosted_settings = hosted::read_settings(
        |name| std::env::var(name).ok(),
        &paths.hosted,
        host_tailnet.is_some(),
    )?;
    let tokens = hosted::read_tokens(&paths.hosted, settings.egress_mode)?;
    let booting = std::time::Instant::now();
    let phase = std::time::Instant::now();
    let prepared = runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await?;
    let prepare_ms = phase.elapsed().as_millis();
    let vmm_sha = runner.vmm_identity().1;
    let hibernate_control = Arc::new(hibernate::HibernateControl::normal());
    let bound_notify = host_tailnet.map(|_| Arc::new(tokio::sync::Notify::new()));
    let (
        hosted::ReadyColdBoot {
            running,
            control_tasks,
            published_tasks,
            timings:
                hosted::ColdBootPhaseTimings {
                    start_ms,
                    handover_ms,
                    network_ms,
                    guest_ms,
                },
        },
        suspender,
    ) = hosted::boot_hosted_vm(
        runner,
        hosted::ColdBootInputs {
            prepared,
            hosted_settings,
            tokens,
            hibernate_control: Arc::clone(&hibernate_control),
            bound_notify: bound_notify.clone(),
            boot_timeout: BOOT_TIMEOUT,
        },
        |running, tokens| {
            // Suspend (#5529) & hibernate (#6647): pauses/wakes, hibernate arming,
            // and from here on every token delivery, held while the VM is paused.
            Arc::new(
                suspend::Suspender::new(
                    running.suspend_control(vmm_sha.clone()),
                    running.generation(),
                    tokens,
                    {
                        let hosted = paths.hosted.clone();
                        let mode = settings.egress_mode;
                        Box::new(move || hosted::read_tokens(&hosted, mode))
                    },
                    Box::new(|record| eprintln!("{}", record.line())),
                )
                .with_snapshot_capture(snapshot_capture_context(
                    engine_root,
                    &paths.run_directory,
                    settings,
                    image,
                    vmm_sha,
                )),
            )
        },
    )
    .await?;
    running.confirm_cw_runtime_moved()?;
    mark_ready(&paths.run_directory)?;
    let api_proxy_preface = running.vsock_relay_preface(
        codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT,
    )?;
    let host_tailnet_guard = host_tailnet.zip(bound_notify).map(|(runtime, notify)| {
        tailnet::HostTailnetGuard::spawn(
            runtime,
            &running.paths().vsock_socket,
            &paths.hosted,
            Arc::clone(&suspender),
            notify,
            api_proxy_preface,
        )
    });
    eprintln!(
        "standard runtime: the guest is up after {} ms (runner_ms={} image_ms={} cw_runtime_ms={} request_ms={} prepare_ms={} start_ms={} handover_ms={} network_ms={} guest_ms={} total_ms={})",
        booting.elapsed().as_millis(),
        timings.runner_ms,
        timings.image_ms,
        timings.cw_runtime_ms,
        timings.request_ms,
        prepare_ms,
        start_ms,
        handover_ms,
        network_ms,
        guest_ms,
        timings.started.elapsed().as_millis(),
    );

    tokio::pin!(stop);
    run_until_stop(
        runner,
        engine_root,
        running,
        suspender,
        hibernate_control,
        control_tasks,
        published_tasks,
        host_tailnet_guard,
        settings,
        image,
        paths,
        stop,
    )
    .await
}

/// Runs `CloudHypervisorRunner::hibernate` on Kubernetes SIGTERM when
/// `hibernate\n` armed the supervisor (`docs/dev/SANDBOX-SLEEP.md`, steps
/// 2–5), writes the sibling metadata record and host-observed
/// `vm-hibernate-record` log line, and exits cleanly.
#[allow(clippy::too_many_arguments)]
async fn perform_hibernate(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    running: &mut crate::runner::RunningVm,
    suspender: &Arc<suspend::Suspender<crate::runner::SuspendControl>>,
    control_tasks: Vec<tokio::task::JoinHandle<()>>,
    published_tasks: Vec<tokio::task::JoinHandle<()>>,
    settings: &PodSettings,
    image: &AdmittedImage,
    paths: &PodPaths,
) -> Result<(), PodRuntimeError> {
    clear_ready(&paths.run_directory);
    for task in &published_tasks {
        task.abort();
    }
    eprintln!("standard runtime: hibernating the VM");
    if let Err(error) = suspender.wake().await {
        eprintln!("standard runtime: hibernate could not wake paused VM: {error}");
    }
    // Wait for any background live-snapshot cleanup from `wake()` so it never
    // races with `runner.hibernate()` staging `checkpoints/out-*`.
    suspender.wait_for_snapshot_cleanup().await;
    let restore_generation = running.generation();
    let vmm_sha = runner.vmm_identity().1;
    let runtime_digest = settings.runtime_image_digest.clone().unwrap_or_default();
    let failure_reason: Option<&'static str> = if hibernate::is_valid_runtime_image_digest(
        &runtime_digest,
    ) {
        match tokio::time::timeout(
            hibernate::hibernate_timeout(settings.memory_mib),
            runner.hibernate(running, Uuid::new_v4()),
        )
        .await
        {
            Ok(Ok(hib)) => {
                let record = hibernate::build_record(
                    settings,
                    image.image_disk_id(),
                    image.build_id_hex(),
                    restore_generation,
                    vmm_sha,
                    runtime_digest,
                    hib.restore,
                );
                match hibernate::write_hibernate_record(engine_root, &record) {
                    Ok(()) => {
                        if settings.workspace_block_device.is_some() {
                            let grant_path =
                                std::env::var_os(ram_blob::RAM_BLOB_UPLOAD_GRANT_FILE_ENV)
                                    .map(PathBuf::from)
                                    .unwrap_or_else(|| {
                                        paths
                                            .run_directory
                                            .join(ram_blob::RAM_BLOB_UPLOAD_GRANT_FILE_NAME)
                                    });
                            match ram_blob::RamBlobUploadGrant::consume_from_file(&grant_path) {
                                Ok(grant) => {
                                    match ram_blob::upload_hibernate_bundle(engine_root, &grant)
                                        .await
                                    {
                                        Ok(stats) => {
                                            eprintln!(
                                                "standard runtime: uploaded encrypted R2 hibernate RAM blob ({} plaintext -> {} ciphertext bytes)",
                                                stats.plaintext_bytes, stats.ciphertext_bytes
                                            );
                                            hibernate::clear_hibernate_artifacts(engine_root);
                                            eprintln!(
                                                "{}",
                                                hibernate::format_hibernated_line(&record)
                                            );
                                            None
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "standard runtime: failed to upload encrypted R2 hibernate RAM blob: {error}"
                                            );
                                            hibernate::clear_hibernate_artifacts(engine_root);
                                            Some("ram-blob-upload-failed")
                                        }
                                    }
                                }
                                Err(error) => {
                                    eprintln!(
                                        "standard runtime: Block PVC hibernate refused without host RAM blob upload grant ({}): {error}",
                                        grant_path.display()
                                    );
                                    hibernate::clear_hibernate_artifacts(engine_root);
                                    Some("missing-ram-blob-upload-grant")
                                }
                            }
                        } else {
                            eprintln!("{}", hibernate::format_hibernated_line(&record));
                            None
                        }
                    }
                    Err(error) => {
                        eprintln!("standard runtime: failed to write hibernate record: {error}");
                        hibernate::clear_hibernate_artifacts(engine_root);
                        Some("record-write-failed")
                    }
                }
            }
            Ok(Err(error)) => {
                eprintln!("standard runtime: hibernate failed: {error}");
                hibernate::clear_hibernate_artifacts(engine_root);
                Some("hibernate-failed")
            }
            Err(_) => {
                eprintln!("standard runtime: hibernate timed out");
                hibernate::clear_hibernate_artifacts(engine_root);
                Some("hibernate-timed-out")
            }
        }
    } else {
        eprintln!(
            "standard runtime: hibernate skipped because CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST is unset"
        );
        Some("missing-runtime-image-digest")
    };

    let result = if let Some(reason) = failure_reason {
        eprintln!("{}", hibernate::format_hibernate_failed_line(reason));
        let exit = tokio::time::timeout(STOP_TIMEOUT, running.stop())
            .await
            .unwrap_or(Ok(ExitClass::StillRunning))?;
        match exit {
            ExitClass::GuestShutdown => Ok(()),
            other => Err(PodRuntimeError::GuestFailed(format!("{other:?}"))),
        }
    } else {
        Ok(())
    };

    for task in control_tasks.into_iter().chain(published_tasks) {
        task.abort();
    }
    result
}

fn snapshot_capture_context(
    engine_root: &Path,
    run_directory: &Path,
    settings: &PodSettings,
    image: &AdmittedImage,
    vmm_sha256: String,
) -> suspend::SnapshotCaptureContext {
    suspend::SnapshotCaptureContext {
        engine_root: engine_root.to_owned(),
        run_directory: run_directory.to_owned(),
        settings: settings.clone(),
        image_disk_id: image.image_disk_id().to_owned(),
        build_id: image.build_id_hex().to_owned(),
        vmm_sha256,
        runtime_image_digest: settings.runtime_image_digest.clone().unwrap_or_default(),
        local_persistent_checkpoint_store: false,
        emit_line: Box::new(|line| eprintln!("{line}")),
    }
}

fn ensure_private_dir(path: &Path) -> Result<PathBuf, PodRuntimeError> {
    use std::os::unix::fs::PermissionsExt as _;
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let root = PrivateRoot::open(path)?;
    Ok(root.path().to_owned())
}

/// Whether the published disk's `index.json` is the image index `named` and
/// selects the disk's manifest for its architecture on Linux. A workspace
/// image is published as an index, and environments name it by that digest.
fn index_selects(
    directory: &Path,
    named: &str,
    record: &crate::image_disk::ImageDiskRecord,
) -> Result<bool, PodRuntimeError> {
    let bytes = match read_bounded(&directory.join(IMAGE_INDEX_NAME), MAX_IMAGE_INDEX_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(PodRuntimeError::ImageMismatch),
    };
    if Sha256Value::calculate(&bytes).to_string() != named {
        return Ok(false);
    }
    #[derive(serde::Deserialize)]
    struct Index {
        manifests: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        digest: String,
        platform: Option<Platform>,
    }
    #[derive(serde::Deserialize)]
    struct Platform {
        os: String,
        architecture: String,
    }
    let index: Index =
        serde_json::from_slice(&bytes).map_err(|_| PodRuntimeError::ImageMismatch)?;
    let manifest = format!("sha256:{}", record.manifest_sha256);
    Ok(index.manifests.iter().any(|entry| {
        entry.digest == manifest
            && entry.platform.as_ref().is_some_and(|platform| {
                platform.os == "linux" && platform.architecture == record.architecture
            })
    }))
}

/// The manifest digest a `repo@sha256:<hex>` reference names.
fn workspace_image_manifest(reference: &str) -> Option<&str> {
    let (_, digest) = reference.rsplit_once("@sha256:")?;
    (digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(digest)
}

/// The guest channel's CID, from the VM's id, as the supervisor derives one.
fn vsock_cid(vm_id: Uuid) -> u32 {
    let bytes = vm_id.as_bytes();
    3 + u32::from_be_bytes([bytes[0], bytes[5], bytes[10], bytes[15]]) % (u32::MAX - 4)
}

fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || !u64::try_from(bytes.len()).is_ok_and(|length| length <= limit) {
        return Err(io::Error::other("size out of bounds"));
    }
    Ok(bytes)
}

fn mark_ready(run_directory: &Path) -> io::Result<()> {
    let directory = run_directory.join(READY_DIRECTORY);
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let staged = directory.join(format!(".{READY_NAME}"));
    fs::write(&staged, b"ready\n")?;
    fs::rename(staged, directory.join(READY_NAME))
}

fn clear_ready(run_directory: &Path) {
    // The Pod is ending; a probe that still reads ready changes nothing.
    let _ = fs::remove_file(run_directory.join(READY_DIRECTORY).join(READY_NAME));
}
