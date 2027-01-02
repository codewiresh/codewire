//! Suspend/resume and hibernate/restore support for `metal-v2` hosted guests
//! (#8109 Gate 1), reusing `pod_runtime`'s exact `Suspender`,
//! `HibernateControl`, and host-observed record formats.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use codewire_vmm_guest_probe::hosted_control::{HostedTokens, HostedWorkspaceInit};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::{
    MetalHostedGuestConfig, MetalHostedVm, MetalHostedVmSpec, build_hosted_settings,
    init_metal_hosted_runner,
};
use crate::CloudHypervisorRunner;
use crate::image_disk::admit_custom;
use crate::pod_runtime::{
    AdmittedImage, BOOT_TIMEOUT, EXIT_POLL, EgressMode, PodImageSource, PodPaths, PodRuntimeError,
    PodSettings, REBIND_TIMEOUT, STOP_TIMEOUT, VmState, admit_published_image, boot_request,
    ensure_private_dir, guest_log, hibernate, hosted, oci_pull, snapshot_checkpoint,
    storage_generation_for_image, suspend,
};
use crate::runner::{ExitClass, RunningVm};

/// Sink receiving host-observed `vm-pause-record`, `vm-pause-state`, and
/// `vm-hibernate-record` lines emitted by the `metal-v2` supervisor.
pub type MetalRecordSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Default record sink writing lines to stderr.
pub fn default_record_sink() -> MetalRecordSink {
    Arc::new(|line: &str| eprintln!("{line}"))
}

/// Computes a deterministic `sha256:<64 hex>` runtime digest from the metal
/// node's immutable `artifacts.lock` and `cw-runtime.lock.json` manifests so
/// hibernate restore admission rejects checkpoints captured on a different
/// node runtime build.
pub fn compute_metal_runtime_digest(runtime_root: &Path) -> Result<String, PodRuntimeError> {
    let artifacts_lock = fs::read(runtime_root.join("artifacts.lock"))?;
    let cw_runtime_lock = fs::read(runtime_root.join("cw-runtime.lock.json"))?;
    Ok(digest_lock_bytes(&artifacts_lock, &cw_runtime_lock))
}

fn digest_lock_bytes(artifacts_lock: &[u8], cw_runtime_lock: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"codewire-metal-v2-runtime-v1\0");
    hasher.update((artifacts_lock.len() as u64).to_le_bytes());
    hasher.update(artifacts_lock);
    hasher.update((cw_runtime_lock.len() as u64).to_le_bytes());
    hasher.update(cw_runtime_lock);
    format!("sha256:{:x}", hasher.finalize())
}

/// Per-VM runtime context retained across standby activation so `MetalHostedVm`
/// can execute `CloudHypervisorRunner::hibernate` on SIGTERM when armed.
pub(super) struct MetalVmBootContext {
    pub(super) runner: Option<CloudHypervisorRunner>,
    pub(super) engine_root: PathBuf,
    pub(super) settings: PodSettings,
    pub(super) image: AdmittedImage,
    pub(super) runtime_root: PathBuf,
}

/// Host-side suspend/resume and hibernate control attached to a live
/// `MetalHostedVm`.
pub(super) struct MetalSleepControl {
    suspender: Arc<suspend::Suspender<crate::runner::SuspendControl>>,
    suspend_control: crate::runner::SuspendControl,
    hibernate_control: Arc<hibernate::HibernateControl>,
    suspend_listener: tokio::task::JoinHandle<()>,
    boot: MetalVmBootContext,
    record_sink: MetalRecordSink,
}

impl MetalSleepControl {
    pub(super) fn attach(
        running: &RunningVm,
        tokens: HostedTokens,
        boot: MetalVmBootContext,
        hibernate_control: Arc<hibernate::HibernateControl>,
        record_sink: MetalRecordSink,
    ) -> Result<Self, PodRuntimeError> {
        Self::attach_with_listener(running, tokens, boot, hibernate_control, record_sink, None)
    }

    pub(super) fn attach_with_listener(
        running: &RunningVm,
        mut tokens: HostedTokens,
        boot: MetalVmBootContext,
        hibernate_control: Arc<hibernate::HibernateControl>,
        record_sink: MetalRecordSink,
        prebound_listener: Option<tokio::net::UnixListener>,
    ) -> Result<Self, PodRuntimeError> {
        // Never persist one-shot Activate resize hints into sleep/resume replays.
        tokens.target_state_disk_bytes = None;
        let vmm_sha = boot
            .runner
            .as_ref()
            .map(|r| r.vmm_identity().1)
            .unwrap_or_default();
        let tokens_for_read = tokens.clone();
        let sink_for_suspender = Arc::clone(&record_sink);
        let sink_for_snapshot = Arc::clone(&record_sink);
        let runtime_image_digest = boot
            .settings
            .runtime_image_digest
            .clone()
            .or_else(|| compute_metal_runtime_digest(&boot.runtime_root).ok())
            .unwrap_or_default();
        let snapshot_ctx = suspend::SnapshotCaptureContext {
            engine_root: boot.engine_root.clone(),
            run_directory: boot.engine_root.join("run"),
            settings: boot.settings.clone(),
            image_disk_id: boot.image.image_disk_id().to_owned(),
            build_id: boot.image.build_id_hex().to_owned(),
            vmm_sha256: vmm_sha.clone(),
            runtime_image_digest,
            local_persistent_checkpoint_store: true,
            emit_line: Box::new(move |line| (sink_for_snapshot)(line)),
        };
        let suspend_control = running.suspend_control(vmm_sha);
        let suspender = Arc::new(
            suspend::Suspender::new(
                suspend_control.clone(),
                running.generation(),
                tokens,
                Box::new(move || Ok(tokens_for_read.clone())),
                Box::new(move |record| (sink_for_suspender)(&record.line())),
            )
            .with_snapshot_capture(snapshot_ctx),
        );
        let suspend_preface = running.vsock_relay_preface(
            codewire_vmm_guest_probe::hosted_control::HOSTED_SUSPEND_VSOCK_PORT,
        )?;
        let suspend_listener = match prebound_listener {
            Some(listener) => suspend::listen_with_listener(
                listener,
                Arc::clone(&suspender),
                Arc::clone(&hibernate_control),
                None,
                suspend_preface,
            ),
            None => suspend::listen(
                &running.paths().vsock_socket,
                Arc::clone(&suspender),
                Arc::clone(&hibernate_control),
                None,
                suspend_preface,
            )?,
        };
        Ok(Self {
            suspender,
            suspend_control,
            hibernate_control,
            suspend_listener,
            boot,
            record_sink,
        })
    }

    pub(super) fn update_after_vmm_upgrade(
        &self,
        running: &RunningVm,
        new_vmm_sha256: Option<String>,
    ) {
        self.suspend_control.update_vmm_endpoints(
            running.api().clone(),
            running.hybrid_target().clone(),
            new_vmm_sha256,
        );
    }

    pub(super) async fn wake(&self) -> Result<(), PodRuntimeError> {
        let _ = self.suspender.wake().await?;
        Ok(())
    }

    pub(super) fn update_live_resources(&mut self, vcpus: Option<u8>, memory_mib: Option<u32>) {
        if let Some(vcpus) = vcpus {
            self.boot.settings.vcpus = vcpus;
        }
        if let Some(memory_mib) = memory_mib {
            self.boot.settings.memory_mib = memory_mib;
        }
        self.suspender
            .update_live_resources(self.boot.settings.vcpus, self.boot.settings.memory_mib);
    }

    pub(super) fn current_live_resources(&self) -> (u8, u32) {
        (self.boot.settings.vcpus, self.boot.settings.memory_mib)
    }

    pub(super) fn is_hibernate_armed(&self) -> bool {
        self.hibernate_control.is_armed()
    }

    pub(super) async fn wait_for_hibernate_arm(&self) {
        self.hibernate_control.wait_for_arm().await;
    }

    pub(super) async fn write_state_when_due(&self) {
        self.suspender.write_state_when_due().await;
    }

    pub(super) fn abort_listener(self) {
        self.suspend_listener.abort();
    }

    /// Stops the VM cleanly, or runs `CloudHypervisorRunner::hibernate` if the
    /// guest daemon armed hibernate before stop.
    pub(super) async fn stop_or_hibernate(
        self,
        running: &mut RunningVm,
    ) -> Result<(), PodRuntimeError> {
        if !self.hibernate_control.is_armed() {
            let result = suspend::stop_awake(
                &self.suspender,
                tokio::time::timeout(STOP_TIMEOUT, running.stop()),
            )
            .await
            .unwrap_or(Ok(ExitClass::StillRunning));
            self.suspend_listener.abort();
            let _ = result?;
            return Ok(());
        }

        if let Err(error) = self.suspender.wake().await {
            eprintln!("metal-v2 runtime: hibernate could not wake paused VM: {error}");
        }
        self.suspender.wait_for_snapshot_cleanup().await;

        let failure_reason: Option<&'static str> = match self.boot.runner.as_ref() {
            None => Some("runner-unavailable"),
            Some(runner) => {
                let runtime_digest = self
                    .boot
                    .settings
                    .runtime_image_digest
                    .clone()
                    .or_else(|| compute_metal_runtime_digest(&self.boot.runtime_root).ok())
                    .unwrap_or_default();
                if !hibernate::is_valid_runtime_image_digest(&runtime_digest) {
                    Some("missing-runtime-image-digest")
                } else {
                    let restore_generation = running.generation();
                    let vmm_sha = runner.vmm_identity().1;
                    match tokio::time::timeout(
                        hibernate::hibernate_timeout(self.boot.settings.memory_mib),
                        runner.hibernate(running, Uuid::new_v4()),
                    )
                    .await
                    {
                        Ok(Ok(hib)) => {
                            let record = hibernate::build_record(
                                &self.boot.settings,
                                self.boot.image.image_disk_id(),
                                self.boot.image.build_id_hex(),
                                restore_generation,
                                vmm_sha,
                                runtime_digest,
                                hib.restore,
                            );
                            match hibernate::write_hibernate_record(&self.boot.engine_root, &record)
                            {
                                Ok(()) => {
                                    (self.record_sink)(&hibernate::format_hibernated_line(&record));
                                    None
                                }
                                Err(error) => {
                                    eprintln!(
                                        "metal-v2 runtime: failed to write hibernate record: {error}"
                                    );
                                    hibernate::clear_hibernate_artifacts(&self.boot.engine_root);
                                    Some("record-write-failed")
                                }
                            }
                        }
                        Ok(Err(error)) => {
                            eprintln!("metal-v2 runtime: hibernate failed: {error}");
                            hibernate::clear_hibernate_artifacts(&self.boot.engine_root);
                            Some("hibernate-failed")
                        }
                        Err(_) => {
                            eprintln!("metal-v2 runtime: hibernate timed out");
                            hibernate::clear_hibernate_artifacts(&self.boot.engine_root);
                            Some("hibernate-timed-out")
                        }
                    }
                }
            }
        };

        let result = if let Some(reason) = failure_reason {
            (self.record_sink)(&hibernate::format_hibernate_failed_line(reason));
            let _ = tokio::time::timeout(STOP_TIMEOUT, running.stop())
                .await
                .unwrap_or(Ok(ExitClass::StillRunning))?;
            Ok(())
        } else {
            Ok(())
        };

        self.suspend_listener.abort();
        result
    }
}

impl MetalHostedVm {
    /// Stop the hosted guest VM for permanent destruction, skipping graceful
    /// guest ACPI poweroff and hibernation while letting Cloud Hypervisor tear
    /// down KVM cleanly via `vmm.shutdown` / `SIGTERM` before `SIGKILL`.
    pub async fn stop_discarding_guest_state(mut self) -> Result<(), PodRuntimeError> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .flush(&self.running);
        if let Some(task) = self.guest_log_task.take() {
            task.abort();
        }
        self.sleep.abort_listener();
        let _ = self.running.stop_discarding_guest_state().await?;
        Ok(())
    }

    /// Trusted `runtime_root` and `runtime-cache` roots derived exclusively
    /// from boot-time supervisor configuration for confining in-place VMM
    /// binary upgrades without trusting untrusted request input.
    pub fn allowed_vmm_upgrade_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        let mut push_unique = |path: PathBuf| {
            if path.is_absolute() && !roots.contains(&path) {
                roots.push(path);
            }
        };
        push_unique(self.sleep.boot.runtime_root.clone());
        if let Some(parent) = self.sleep.boot.runtime_root.parent()
            && parent.file_name().and_then(|n| n.to_str()) == Some("runtime-cache")
        {
            push_unique(parent.to_path_buf());
        }
        if let Some(r_dir) = self.sleep.boot.engine_root.parent()
            && r_dir.file_name().and_then(|n| n.to_str()) == Some("r")
            && let Some(state_root) = r_dir.parent()
        {
            push_unique(state_root.join("runtime-cache"));
        }
        roots
    }

    /// Upgrades the live Cloud Hypervisor VMM process in place on the same
    /// node (`CH v1 -> CH v2`) via sparse `MAP_PRIVATE` local `unix:`
    /// migration under `checkpoints/upgrade-rx.sock`, suppressing
    /// `ExitClass::NetworkWorkerFailure` while `__native-network-worker`
    /// respawns onto CH v2 `vsock.sock:7775` and updating `MetalSleepControl`
    /// to target CH v2 on commit (#8109 Pillar 3).
    pub async fn upgrade_vmm_in_place(
        &mut self,
        mut options: crate::runner::VmmUpgradeOptions,
    ) -> Result<crate::runner::VmmUpgradeReport, crate::runner::VmmUpgradeError> {
        // Always enforce supervisor-owned trusted runtime roots rather than
        // allowing callers to widen confinement.
        options.allowed_roots = self.allowed_vmm_upgrade_roots();
        let target_sha = options.new_vmm_sha256.clone();

        // If the VM is currently suspended/paused, wake it before upgrading.
        if let Err(err) = self.sleep.wake().await {
            return Err(crate::runner::VmmUpgradeError::Preparation(format!(
                "wake suspended VM before VMM upgrade failed: {err}"
            )));
        }
        let pre_pid = self.running.process_identity().pid;
        let result = self.running.upgrade_vmm_in_place(options).await;
        // Even if a post-commit step (such as state-file persistence or network
        // worker reattach) fails after CH v2 replaced CH v1 in `self.running`,
        // update `MetalSleepControl` unconditionally so `SuspendControl` never
        // stays pointed at dead CH v1.
        if self.running.process_identity().pid != pre_pid {
            let committed_sha = match &result {
                Ok(report) => report.new_vmm_sha256.clone(),
                Err(_) => Some(target_sha),
            };
            self.sleep
                .update_after_vmm_upgrade(&self.running, committed_sha);
        }
        result
    }
}

/// Attempts to admit and restore a hibernated `metal-v2` VM when
/// `spec.restore_generation` is set. Returns `Ok(Some(vm))` when restore and
/// post-restore `rebind-ok\n` succeed, or `Ok(None)` after emitting a host
/// `fallback` record and clearing hibernate artifacts so the caller cold-boots
/// cleanly from the retained workspace disk.
pub(super) async fn try_restore_metal_hosted_hibernate(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
    expected_generation: u64,
    record_sink: MetalRecordSink,
) -> Result<Option<MetalHostedVm>, PodRuntimeError> {
    let t_restore = Instant::now();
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
    let runner_init_ms = t_runner_init.elapsed().as_millis();
    let state_disk_path =
        crate::state::state_disk_path(&engine_root, crate::pod_runtime::POD_VM_ID);
    let use_direct_io = spec.workspace_block_device.is_some()
        || crate::fs_clone::state_disk_or_dir_supports_direct_io(&state_disk_path, &engine_root);
    let runner = runner
        .with_state_disk_direct(use_direct_io)
        .with_state_disk_io_uring(use_direct_io)
        .with_disk_rate_limiter(Some(
            cfg.disk_rate_limiter
                .unwrap_or_else(crate::cloud_hypervisor::DiskRateLimiter::metal_default),
        ));
    let runtime_digest = compute_metal_runtime_digest(&cfg.runtime_root)?;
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
        root_disk_bytes: crate::pod_runtime::settings::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
        workspace_image,
        image_source,
        platform_peers: cfg.platform_peers.clone(),
        udp_peers: Vec::new(),
        vm_state: VmState::Existing,
        egress_mode: EgressMode::Broker,
        workspace_init,
        restore_generation: Some(expected_generation),
        runtime_image_digest: Some(runtime_digest),
        oci_pull_only: false,
        workspace_block_device: spec.workspace_block_device.clone(),
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    };

    let t_image_admit = Instant::now();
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
    let image_admit_ms = t_image_admit.elapsed().as_millis();
    let storage_generation = storage_generation_for_image(&image)?;
    let t_admit = Instant::now();
    let vmm_sha = runner.vmm_identity().1;
    let snapshot_checkpoint::AdmittedPendingRestore {
        kind: restore_kind,
        record,
        state_bytes,
    } = match snapshot_checkpoint::admit_pending_restore_with_state_bytes(
        &engine_root,
        &settings,
        snapshot_checkpoint::RestoreAdmission {
            image_disk_id: image.image_disk_id(),
            build_id: image.build_id_hex(),
            root_generation: &storage_generation,
            expected_generation,
            current_vmm_sha256: &vmm_sha,
        },
    ) {
        Ok(admitted) => admitted,
        Err((restore_kind, reason)) => {
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            (record_sink)(&restore_kind.format_fallback_line(expected_generation, reason));
            return Ok(None);
        }
    };
    let admit_ms = t_admit.elapsed().as_millis();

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

    let mut restore_request = boot_request(
        &settings,
        &paths,
        &engine_root,
        &image,
        catalog,
        Some(record.to_admitted_restore_boot(state_bytes)),
        false,
    )?;
    restore_request.nested_kvm = spec.nested_kvm;

    let t_prepare = Instant::now();
    let prepared = match runner
        .prepare_hosted(
            restore_request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!("metal-v2 runtime: live restore prepare failed: {error}");
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            (record_sink)(&restore_kind.format_fallback_line(
                expected_generation,
                hibernate::FallbackReason::RestoreFailed,
            ));
            return Ok(None);
        }
    };
    let prepare_ms = t_prepare.elapsed().as_millis();
    let prepare_timings = prepared.prepare_timings();
    let log_forwarder = guest_log::forward_to(&prepared.paths().vsock_socket, tokio::io::stderr())?;
    // Pre-bind vsock 7784 before `start_hosted_restored` thaws `/workload` so
    // `cw-daemon`'s immediate `rebind-ok\n` queues in the kernel listen backlog
    // and succeeds on attempt #1 without hitting `ECONNREFUSED` or retry sleep.
    let (suspend_listener, suspend_socket_path) =
        suspend::bind_listener(&prepared.paths().vsock_socket)?;
    let prestart_params = prepared
        .prestart_network_stack_params(&cfg.cw_binary, BOOT_TIMEOUT)
        .map_err(PodRuntimeError::from);
    let prestart_params = match prestart_params {
        Ok(params) => params,
        Err(error) => {
            drop(suspend_listener);
            let _ = fs::remove_file(&suspend_socket_path);
            log_forwarder.abort();
            eprintln!("metal-v2 runtime: live restore network prestart prep failed: {error}");
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            (record_sink)(&restore_kind.format_fallback_line(
                expected_generation,
                hibernate::FallbackReason::RestoreFailed,
            ));
            return Ok(None);
        }
    };
    let t_start = Instant::now();
    let (start_res, prestart_res) = tokio::join!(
        runner.start_hosted_restored(prepared, hosted_settings, tokens.clone()),
        crate::runner::PrestartedNetworkStack::start(prestart_params),
    );
    let mut running = match start_res {
        Ok(running) => running,
        Err(error) => {
            drop(suspend_listener);
            let _ = fs::remove_file(&suspend_socket_path);
            if let Ok(prestarted) = prestart_res {
                prestarted.stop().await;
            }
            log_forwarder.abort();
            eprintln!("metal-v2 runtime: live restore start failed: {error}");
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            (record_sink)(&restore_kind.format_fallback_line(
                expected_generation,
                hibernate::FallbackReason::RestoreFailed,
            ));
            return Ok(None);
        }
    };
    let restore_ms = t_start.elapsed().as_millis();

    let hibernate_control = Arc::new(hibernate::HibernateControl::awaiting_rebind());
    let sleep = match MetalSleepControl::attach_with_listener(
        &running,
        tokens,
        MetalVmBootContext {
            runner: Some(runner),
            engine_root: engine_root.clone(),
            settings,
            image,
            runtime_root: cfg.runtime_root.clone(),
        },
        Arc::clone(&hibernate_control),
        Arc::clone(&record_sink),
        Some(suspend_listener),
    ) {
        Ok(sleep) => sleep,
        Err(error) => {
            let _ = fs::remove_file(&suspend_socket_path);
            if let Ok(prestarted) = prestart_res {
                prestarted.stop().await;
            }
            log_forwarder.abort();
            let _ = running.stop_discarding_guest_state().await;
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            (record_sink)(&restore_kind.format_fallback_line(
                expected_generation,
                hibernate::FallbackReason::RestoreFailed,
            ));
            return Err(error);
        }
    };

    let t_net = Instant::now();
    let prestarted = match prestart_res {
        Ok(prestarted) => prestarted,
        Err(error) => {
            sleep.suspend_listener.abort();
            log_forwarder.abort();
            let _ = running.stop_discarding_guest_state().await;
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
            eprintln!("metal-v2 runtime: restored VM network prestart failed: {error}");
            (record_sink)(&restore_kind.format_fallback_line(
                expected_generation,
                hibernate::FallbackReason::RestoreFailed,
            ));
            return Ok(None);
        }
    };
    if let Err(error) = running
        .attach_prestarted_network_worker(prestarted, &cfg.cw_binary, BOOT_TIMEOUT)
        .await
    {
        sleep.suspend_listener.abort();
        log_forwarder.abort();
        let _ = running.stop_discarding_guest_state().await;
        snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
        eprintln!("metal-v2 runtime: restored VM network worker failed: {error}");
        (record_sink)(&restore_kind.format_fallback_line(
            expected_generation,
            hibernate::FallbackReason::RestoreFailed,
        ));
        return Ok(None);
    }
    let network_worker_ms = t_net.elapsed().as_millis();

    let t_rebind = Instant::now();
    let rebind_deadline = tokio::time::Instant::now() + REBIND_TIMEOUT;
    let rebound = loop {
        tokio::select! {
            () = hibernate_control.wait_for_rebind() => break true,
            () = tokio::time::sleep_until(rebind_deadline) => {
                eprintln!("metal-v2 runtime: timed out waiting for restored daemon re-bind");
                break false;
            }
            () = tokio::time::sleep(EXIT_POLL) => {
                match running.try_exit() {
                    Ok(ExitClass::StillRunning) => {}
                    Ok(exit) => {
                        eprintln!("metal-v2 runtime: restored VM exited before re-bind: {exit:?}");
                        break false;
                    }
                    Err(error) => {
                        eprintln!("metal-v2 runtime: restored VM exit poll failed: {error}");
                        break false;
                    }
                }
            }
        }
    };

    if !rebound {
        sleep.suspend_listener.abort();
        log_forwarder.abort();
        let _ = running.stop_discarding_guest_state().await;
        snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
        (record_sink)(
            &restore_kind
                .format_fallback_line(expected_generation, hibernate::FallbackReason::RebindFailed),
        );
        return Ok(None);
    }

    let rebind_ms = t_rebind.elapsed().as_millis();
    snapshot_checkpoint::clear_restore_metadata(&engine_root);
    sleep
        .suspender
        .spawn_restore_checkpoint_cleanup(engine_root.clone())
        .await;
    let restore_report = running.restore_report();
    let tokens_ack = restore_report
        .as_ref()
        .and_then(|report| report.tokens_ack.clone())
        .unwrap_or_default();
    let (restore_admit_ms, restore_vmm_ms, restore_resume_ms, restore_thaw_ms) =
        match restore_report.as_ref() {
            Some(report) => (
                report.admit.as_millis(),
                report.vmm.as_millis(),
                report.resume.as_millis(),
                report.thaw.as_millis(),
            ),
            None => (0, 0, 0, 0),
        };
    (record_sink)(&restore_kind.format_restored_line(expected_generation));
    eprintln!(
        "metal-hosted-timing: phase=hibernate-restore vm_id={} generation={} runner_init_ms={} image_admit_ms={} admit_ms={} prepare_ms={} prepare_preflight_ms={} prepare_admit_restore_ms={} prepare_runtime_disks_ms={} prepare_state_disks_ms={} prepare_seed_diag_ms={} prepare_pvh_ms={} prepare_cmd_ms={} restore_ms={} restore_admit_ms={} restore_vmm_ms={} restore_resume_ms={} restore_thaw_ms={} network_worker_ms={} rebind_ms={} inline_bound={} daemon_ready={} restore_total_ms={}",
        spec.vm_id,
        expected_generation,
        runner_init_ms,
        image_admit_ms,
        admit_ms,
        prepare_ms,
        prepare_timings.preflight_and_abi.as_millis(),
        prepare_timings.admit_restore.as_millis(),
        prepare_timings.runtime_disks.as_millis(),
        prepare_timings.state_disks.as_millis(),
        prepare_timings.seed_and_diag.as_millis(),
        prepare_timings.pvh_kernel.as_millis(),
        prepare_timings.command_build.as_millis(),
        restore_ms,
        restore_admit_ms,
        restore_vmm_ms,
        restore_resume_ms,
        restore_thaw_ms,
        network_worker_ms,
        rebind_ms,
        tokens_ack.inline_bound,
        tokens_ack.daemon_ready,
        t_restore.elapsed().as_millis(),
    );

    let refusals = std::sync::Mutex::new(
        crate::pod_runtime::egress_signal::RefusalSignal::with_vm_id(
            running.generation(),
            spec.vm_id.clone(),
            Instant::now(),
        ),
    );
    Ok(Some(MetalHostedVm {
        running,
        guest_log_task: Some(log_forwarder.into_task()),
        sleep,
        refusals,
        tokens_ack,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metal_runtime_digest_is_valid_and_sensitive_to_lock_changes() {
        let d1 = digest_lock_bytes(b"artifacts-v1", b"cw-runtime-v1");
        let d2 = digest_lock_bytes(b"artifacts-v1", b"cw-runtime-v1");
        let d3 = digest_lock_bytes(b"artifacts-v2", b"cw-runtime-v1");
        let d4 = digest_lock_bytes(b"artifacts-v1", b"cw-runtime-v2");
        assert!(hibernate::is_valid_runtime_image_digest(&d1));
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_ne!(d1, d4);
    }
}
