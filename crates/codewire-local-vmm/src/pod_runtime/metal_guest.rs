//! Hosted Codewire guest boot helper for `cw-metal-worker` (#8109 Gate 1).
//!
//! Reuses `cw __pod-runtime`'s exact `CloudHypervisorRunner`, published
//! workspace image disk admission, `SetupPack`, `HostedControl` handover, and
//! `cw-egress` broker network worker so `metal-v2` VMs boot the identical
//! production guest (`cw-daemon` + `sshd` + `cwegress0` broker) without
//! duplicating guest-boot or confinement logic.

use std::collections::BTreeMap;
use std::fs::File;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_DAEMON_GUEST_PORT, HostedSettings, HostedTokens, HostedWorkspaceInit,
};

use super::{
    BOOT_TIMEOUT, EgressMode, POD_VM_ID, PodImageSource, PodPaths, PodRuntimeError, PodSettings,
    VmState, admit_published_image, baked_catalog, boot_request, ensure_private_dir, guest_log,
    hosted,
};
use crate::runner::RunningVm;
use crate::{CloudHypervisorRunner, RunnerConfig};

/// Static node-level configuration for booting full Codewire hosted guests on
/// a `cw-metal-worker` node.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
}

/// Shape inputs for booting an unclaimed standby VM (zero tenant identity or
/// tokens) prior to [`activate_metal_hosted_standby`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetalHostedStandbySpec {
    /// Short per-VM engine root (kept short so `<engine_root>/vms/<uuid>/vsock.sock`
    /// stays well below Linux's 108-byte `sun_path` limit).
    pub engine_root: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
}

/// Per-VM launch inputs passed by `cw-metal-worker` to boot one hosted guest.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
}

/// Pre-booted standby VM waiting at the vsock hosted-control gate with full
/// `HostedWorkspaceInit::Systemd` and zero tenant identity, org, env, or tokens.
pub struct MetalHostedStandbyVm {
    running: RunningVm,
    log_forwarder: guest_log::GuestLogForwarder,
}

impl MetalHostedStandbyVm {
    pub fn pid(&self) -> u32 {
        self.running.process_identity().pid
    }

    pub async fn stop(mut self) -> Result<(), PodRuntimeError> {
        self.log_forwarder.abort();
        let _ = self.running.stop().await?;
        Ok(())
    }
}

/// Live hosted guest VM managed by `cw-metal-worker`.
pub struct MetalHostedVm {
    running: RunningVm,
    guest_log_task: Option<tokio::task::JoinHandle<()>>,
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

    /// Gracefully stop the hosted guest VM and its network worker, preserving
    /// its on-disk workspace state for a subsequent start/resume.
    pub async fn stop(mut self) -> Result<(), PodRuntimeError> {
        if let Some(task) = self.guest_log_task.take() {
            task.abort();
        }
        let _ = self.running.stop().await?;
        Ok(())
    }
}

/// Boot an unclaimed standby VM (`prepare_hosted` + `runner.start` with full
/// `HostedWorkspaceInit::Systemd`) and stop at the vsock `hosted::hand_over`
/// gate with zero tenant state.
pub async fn boot_metal_hosted_standby(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedStandbySpec,
) -> Result<MetalHostedStandbyVm, PodRuntimeError> {
    let t_boot = Instant::now();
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

    let runner = CloudHypervisorRunner::new(RunnerConfig {
        state_root: engine_root.clone(),
        artifact_root: paths.artifact_root.clone(),
        artifact_lock: paths.artifact_lock.clone(),
    })
    .await?;
    let (cw_runtime_root, catalog) =
        baked_catalog::resolve_cw_runtime(&engine_root, &paths.cw_runtime_lock)?;
    let runner = runner.with_cw_runtime_root(cw_runtime_root)?;

    let disk_bytes = u64::from(spec.disk_gib.max(2)) * 1024 * 1024 * 1024;
    let state_exists = engine_root
        .join("vms")
        .join(POD_VM_ID.to_string())
        .join("disks")
        .join("state.raw")
        .exists();
    let settings = PodSettings {
        vcpus: u8::try_from(spec.vcpus.clamp(1, 64)).unwrap_or(1),
        memory_mib: spec.memory_mib.max(512),
        state_disk_bytes: disk_bytes,
        root_disk_bytes: super::settings::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: None,
        workspace_image: cfg.workspace_image.clone(),
        image_source: PodImageSource::ImageDisk {
            image_disk_id: cfg.image_disk_id.clone(),
            build_id: cfg.image_disk_build_id.clone(),
        },
        platform_peers: cfg.platform_peers.clone(),
        udp_peers: Vec::new(),
        vm_state: if state_exists {
            VmState::Existing
        } else {
            VmState::New
        },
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

    let image = admit_published_image(
        &settings,
        &paths,
        &cfg.image_disk_id,
        &cfg.image_disk_build_id,
    )?;

    let request = boot_request(
        &settings,
        &paths,
        &engine_root,
        &image,
        catalog,
        None,
        false,
    )?;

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
    let t_start = Instant::now();
    let mut running = match runner.start(prepared).await {
        Ok(running) => running,
        Err(error) => {
            log_forwarder.abort();
            return Err(error.into());
        }
    };
    let start_ms = t_start.elapsed().as_millis();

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
        let _ = running.stop().await;
        return Err(error.into());
    }
    let network_worker_ms = t_net.elapsed().as_millis();
    eprintln!(
        "metal-hosted-timing: phase=standby vcpus={} memory_mib={} disk_gib={} prepare_ms={} start_ms={} network_worker_ms={} standby_total_ms={}",
        spec.vcpus,
        spec.memory_mib,
        spec.disk_gib,
        prepare_ms,
        start_ms,
        network_worker_ms,
        t_boot.elapsed().as_millis(),
    );

    Ok(MetalHostedStandbyVm {
        running,
        log_forwarder,
    })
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
    let t_activate = Instant::now();
    let hosted_settings = build_hosted_settings(cfg, spec)?;
    let tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("metal hosted daemon tokens"))?;

    let MetalHostedStandbyVm {
        mut running,
        log_forwarder,
    } = standby;

    let t_hand_over = Instant::now();
    if let Err(error) = hosted::hand_over(&running, hosted_settings, tokens).await {
        log_forwarder.abort();
        let _ = running.stop().await;
        return Err(error);
    }
    let hand_over_ms = t_hand_over.elapsed().as_millis();

    eprintln!(
        "metal-hosted-timing: phase=activate vm_id={} hand_over_ms={} activate_total_ms={}",
        spec.vm_id,
        hand_over_ms,
        t_activate.elapsed().as_millis(),
    );

    Ok(MetalHostedVm {
        running,
        guest_log_task: Some(log_forwarder.into_task()),
    })
}

/// Boot a full Codewire hosted guest (`cw-daemon` + `sshd` + `cw-egress` broker)
/// using `CloudHypervisorRunner` and wait for guest terminal readiness.
pub async fn boot_metal_hosted_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
) -> Result<MetalHostedVm, PodRuntimeError> {
    // Validate settings and tokens up front before booting Cloud Hypervisor so
    // bad specs fail fast without spinning up a VM.
    let _ = build_hosted_settings(cfg, spec)?;
    let tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("metal hosted daemon tokens"))?;

    let standby = boot_metal_hosted_standby(
        cfg,
        &MetalHostedStandbySpec {
            engine_root: spec.engine_root.clone(),
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            disk_gib: spec.disk_gib,
        },
    )
    .await?;
    activate_metal_hosted_standby(standby, cfg, spec).await
}

fn build_hosted_settings(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedVmSpec,
) -> Result<HostedSettings, PodRuntimeError> {
    let mut env_map = cfg.hosted_env.clone();
    env_map.insert(
        "CODEWIRE_WORKSPACE_SHIM_ADDR".to_owned(),
        format!("127.0.0.1:{HOSTED_DAEMON_GUEST_PORT}"),
    );
    env_map.insert("CODEWIRE_POD_UID".to_owned(), spec.claim_uid.clone());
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
pub fn seed_empty_state_disk_from_template(
    template_root: &Path,
    engine_root: &Path,
    disk_gib: u32,
) -> Result<Option<(PathBuf, &'static str)>, PodRuntimeError> {
    let disk_gib = disk_gib.max(2);
    let disk_bytes = u64::from(disk_gib) * 1024 * 1024 * 1024;
    let vm_dir = engine_root.join("vms").join(POD_VM_ID.to_string());
    let disks_dir = vm_dir.join("disks");
    let dst = disks_dir.join("state.raw");
    if dst.exists() {
        return Ok(None);
    }

    ensure_private_dir(template_root)?;
    let template_engine = ensure_private_dir(&template_root.join(format!("state-{disk_gib}g")))?;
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
    let (_target, mode) = crate::fs_clone::clone_or_copy(&source, &dst, |_| Ok(()))?;
    Ok(Some((dst, mode.as_str())))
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
}
