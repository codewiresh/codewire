//! Confidential AMD SEV-SNP hosted-guest boot and lifecycle for
//! `cw-metal-worker` (#8399).
//!
//! Launches a measured Cloud Hypervisor `v55.0` SEV-SNP VM via
//! [`CloudHypervisorRunner::start_confidential_snp`], attaches
//! `cw __native-network-worker` in L4 broker mode (including the Trustee KBS
//! peer) before hosted control handoff, and hands over settings and tokens
//! without host-relayed inline workspace bindings.
//!
//! [`MetalHostedConfidentialVm`] intentionally exposes no pause, wake,
//! hibernate, or snapshot controls at the type level.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddrV4};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use codewire_egress_policy::CompiledPolicy;
use codewire_vmm_guest_probe::confidential::init_data::ConfidentialInitData;
use codewire_vmm_guest_probe::hosted_control::{HostedMessage, HostedSettings, HostedTokens};
use sha2::{Digest as _, Sha256};

use super::super::confidential::{
    ConfidentialMode, ConfidentialRuntimeError, PodConfidentialSettings, UntrustedHostCapabilities,
};
use super::super::settings::{EgressMode, PodImageSource, PodSettings};
use super::super::{
    BOOT_TIMEOUT, CONFIDENTIAL_BOOT_TIMEOUT, DAEMON_VSOCK_PORT, POD_VM_ID, PodPaths,
    PodRuntimeError, STOP_TIMEOUT, admit_published_image, ensure_private_dir, next_generation,
    vsock_cid,
};
use super::{
    MetalHostedGuestConfig, build_hosted_settings_for_claim_uid, init_metal_hosted_runner,
};
use crate::runner::{ConfidentialRunningVm, ConfidentialSnpLaunchRequest};

/// Filename of the per-VM ciphertext-only encrypted workspace disk inside
/// `<engine_root>/state/`.
pub const CONFIDENTIAL_WORKSPACE_DISK_FILENAME: &str = "confidential-workspace.raw";

/// Maximum SEV-SNP vCPU count accepted by Cloud Hypervisor and RVPS.
const MAX_SEV_SNP_VCPUS: u32 = 128;

/// Minimum and maximum SEV-SNP guest memory bounds in MiB.
const MIN_SEV_SNP_MEMORY_MIB: u32 = 256;
const MAX_SEV_SNP_MEMORY_MIB: u32 = 65_536;

/// Per-VM launch inputs passed by `cw-metal-worker` to boot one confidential
/// AMD SEV-SNP hosted guest.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetalHostedConfidentialSpec {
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
    /// Path to the unmodified `init_data.toml` file staged inside the VM's
    /// private state directory (`0400`, owned by the VM's `uid_slot`).
    pub init_data_path: PathBuf,
    /// Lowercase 64-hex `SHA-256` digest of `init_data_path`, verified before
    /// launching Cloud Hypervisor.
    pub host_data_hex: String,
    /// Optional explicit raw workspace block device path. When `None`, the
    /// worker uses `<engine_root>/state/confidential-workspace.raw`, creating
    /// it on first boot and preserving ciphertext across stop/start restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_block_device: Option<PathBuf>,
}

/// Live handle to a confidential AMD SEV-SNP hosted guest VM managed by
/// `cw-metal-worker`.
///
/// Pause, wake, hibernate, and VM snapshot methods are intentionally absent at
/// the type level.
pub struct MetalHostedConfidentialVm {
    running: ConfidentialRunningVm,
}

impl MetalHostedConfidentialVm {
    pub fn pid(&self) -> u32 {
        self.running.pid()
    }

    pub fn api_socket(&self) -> &Path {
        &self.running.paths().api_socket
    }

    pub fn vsock_socket(&self) -> &Path {
        &self.running.paths().vsock_socket
    }

    pub fn try_wait_vmm(&mut self) -> Result<Option<std::process::ExitStatus>, PodRuntimeError> {
        Ok(self.running.try_wait_vmm()?)
    }

    pub fn network_worker_exited(&mut self) -> Result<bool, PodRuntimeError> {
        Ok(self.running.network_worker_exited()?)
    }

    /// Event-driven, cancel-safe wait until the confidential VMM, network
    /// worker, or egress broker exits (zero idle wakeups).
    pub async fn wait_exit(&mut self) -> Result<(), PodRuntimeError> {
        Ok(self.running.wait_exit().await?)
    }

    /// Gracefully shut down the confidential SEV-SNP VM and its L4 network
    /// worker without taking any memory snapshot or hibernate checkpoint.
    pub async fn stop(self) -> Result<(), PodRuntimeError> {
        self.running.stop(STOP_TIMEOUT).await?;
        Ok(())
    }
}

/// Verifies an existing `confidential-workspace.raw` file opened with
/// `O_NOFOLLOW` is a regular file with exact mode `0600` owned by
/// `expected_uid`. Fails closed on symlinks, non-regular files, mode drift,
/// or UID mismatch.
#[cfg(unix)]
fn verify_existing_confidential_workspace_disk(
    disk_path: &Path,
    expected_uid: u32,
) -> Result<Option<PathBuf>, PodRuntimeError> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(disk_path)
    {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(PodRuntimeError::Confidential(
                    ConfidentialRuntimeError::PolicyViolation(
                        "confidential workspace disk path must be a regular file",
                    ),
                ));
            }
            if (meta.permissions().mode() & 0o777) != 0o600 {
                return Err(PodRuntimeError::Confidential(
                    ConfidentialRuntimeError::PolicyViolation(
                        "confidential workspace disk must have mode 0600",
                    ),
                ));
            }
            if meta.uid() != expected_uid {
                return Err(PodRuntimeError::Confidential(
                    ConfidentialRuntimeError::PolicyViolation(
                        "confidential workspace disk must be owned by the VM UID",
                    ),
                ));
            }
            Ok(Some(disk_path.to_path_buf()))
        }
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => Err(PodRuntimeError::Confidential(
            ConfidentialRuntimeError::PolicyViolation(
                "confidential workspace disk path must not be a symlink",
            ),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Ensures the per-VM ciphertext-only raw workspace disk exists at
/// `<engine_root>/state/confidential-workspace.raw` (`0600`), preserving any
/// existing file untouched so LUKS2 + dm-integrity ciphertext survives
/// `stop_vm -> start_vm` restarts. Pre-existing files are verified via
/// `O_NOFOLLOW`, regular-file, `0600` mode, and VM-UID ownership checks.
pub fn ensure_confidential_workspace_disk(
    engine_root: &Path,
    disk_gib: u32,
) -> Result<PathBuf, PodRuntimeError> {
    let state_dir = ensure_private_dir(&engine_root.join("state"))?;
    let disk_path = state_dir.join(CONFIDENTIAL_WORKSPACE_DISK_FILENAME);
    // SAFETY: `geteuid` has no preconditions and cannot fail on Unix.
    let expected_uid = unsafe { libc::geteuid() };
    if let Some(existing) = verify_existing_confidential_workspace_disk(&disk_path, expected_uid)? {
        return Ok(existing);
    }

    if disk_gib == 0 {
        return Err(PodRuntimeError::Confidential(
            ConfidentialRuntimeError::InvalidSetting("disk_gib"),
        ));
    }
    let bytes = u64::from(disk_gib) * 1024 * 1024 * 1024;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&disk_path)?;
    file.set_len(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    Ok(disk_path)
}

/// Validates that `raw_init_data` matches `expected_host_data_hex` and parses
/// as a valid [`ConfidentialInitData`] payload.
pub fn validate_init_data_bytes(
    raw_init_data: &[u8],
    expected_host_data_hex: &str,
) -> Result<ConfidentialInitData, PodRuntimeError> {
    let digest = Sha256::digest(raw_init_data);
    let mut actual_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut actual_hex, "{byte:02x}");
    }
    if actual_hex != expected_host_data_hex {
        return Err(PodRuntimeError::Confidential(
            ConfidentialRuntimeError::PolicyViolation(
                "confidential init_data SHA-256 does not match host_data_hex",
            ),
        ));
    }
    ConfidentialInitData::parse_raw(raw_init_data).map_err(|_| {
        PodRuntimeError::Confidential(ConfidentialRuntimeError::InvalidSetting(
            "CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH",
        ))
    })
}

/// Builds hosted daemon settings for a confidential SEV-SNP guest, stripping
/// any host-relayed `inline_binding_pubkey` and `host_tailnet_enabled`
/// (confidential guests obtain their workspace binding credential via Trustee
/// KBS and terminate WireGuard strictly inside encrypted RAM).
pub fn build_confidential_hosted_settings(
    cfg: &MetalHostedGuestConfig,
    claim_uid: &str,
) -> Result<HostedSettings, PodRuntimeError> {
    let mut sanitized = cfg.clone();
    sanitized.inline_binding_pubkey = None;
    sanitized.host_tailnet_enabled = false;
    sanitized
        .hosted_env
        .remove(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV);
    build_hosted_settings_for_claim_uid(&sanitized, claim_uid, false, &[])
}

/// Extracts a literal `IPv4:port` Trustee KBS peer from parsed `init_data`, if
/// `kbs_url` targets a routable literal IPv4 address.
pub fn extract_kbs_peer_from_init_data(init_data: &ConfidentialInitData) -> Option<SocketAddrV4> {
    let parsed = url::Url::parse(init_data.kbs_url.trim()).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    let IpAddr::V4(ip) = host.parse::<IpAddr>().ok()? else {
        return None;
    };
    if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() {
        return None;
    }
    let port = parsed.port_or_known_default().filter(|&p| p != 0)?;
    Some(SocketAddrV4::new(ip, port))
}

/// Merges base platform peers with an optional Trustee KBS peer without
/// duplicates.
pub fn build_confidential_platform_peers(
    base_peers: &[SocketAddrV4],
    kbs_peer: Option<SocketAddrV4>,
) -> Vec<SocketAddrV4> {
    let mut unique = BTreeSet::new();
    let mut out = Vec::with_capacity(base_peers.len() + usize::from(kbs_peer.is_some()));
    for &peer in base_peers {
        if unique.insert(peer) {
            out.push(peer);
        }
    }
    if let Some(peer) = kbs_peer
        && unique.insert(peer)
    {
        out.push(peer);
    }
    out
}

/// Boots a confidential AMD SEV-SNP hosted guest VM on `cw-metal-worker`.
///
/// Enforces untrusted-host policy, verifies `SHA-256(init_data) == host_data_hex`,
/// launches Cloud Hypervisor `v55.0` with `--platform sev_snp=on` and admitted
/// `stage0.igvm`, starts `cw __native-network-worker` in L4 broker mode before
/// hosted control handoff so the guest can attest to Trustee KBS and unlock
/// its encrypted LUKS2 workspace, and waits for the authenticated terminal
/// boot stage (`DaemonStarted`).
pub async fn boot_metal_hosted_confidential_vm(
    cfg: &MetalHostedGuestConfig,
    spec: &MetalHostedConfidentialSpec,
) -> Result<MetalHostedConfidentialVm, PodRuntimeError> {
    let t_boot = Instant::now();
    if spec.vcpus == 0 || spec.vcpus > MAX_SEV_SNP_VCPUS {
        return Err(PodRuntimeError::Setting("confidential SEV-SNP vcpus"));
    }
    if !(MIN_SEV_SNP_MEMORY_MIB..=MAX_SEV_SNP_MEMORY_MIB).contains(&spec.memory_mib) {
        return Err(PodRuntimeError::Setting("confidential SEV-SNP memory_mib"));
    }
    let vcpus_u8 =
        u8::try_from(spec.vcpus).map_err(|_| PodRuntimeError::Setting("confidential vcpus"))?;

    let raw_init_data = fs::read(&spec.init_data_path)?;
    let parsed_init_data = validate_init_data_bytes(&raw_init_data, &spec.host_data_hex)?;
    let workspace_mode = parsed_init_data.workspace_verity.is_some();

    let engine_root = ensure_private_dir(&spec.engine_root)?;
    let run_directory = ensure_private_dir(&engine_root.join("run"))?;
    let workspace_block_device = match &spec.workspace_block_device {
        Some(path) => path.clone(),
        None => ensure_confidential_workspace_disk(&engine_root, spec.disk_gib)?,
    };

    let confidential_settings = PodConfidentialSettings {
        mode: ConfidentialMode::SevSnp,
        init_data_path: spec.init_data_path.clone(),
        workspace_block_device: workspace_block_device.clone(),
    };
    let image_source = PodImageSource::ImageDisk {
        image_disk_id: cfg.image_disk_id.clone(),
        build_id: cfg.image_disk_build_id.clone(),
    };
    confidential_settings.validate_untrusted_host_policy(&UntrustedHostCapabilities {
        egress_mode: EgressMode::Broker,
        host_tailnet_enabled: false,
        host_api_proxy_enabled: false,
        restore_generation: None,
        hibernate_or_suspend_enabled: false,
        live_migration_enabled: false,
        image_source: image_source.clone(),
    })?;

    let hosted_settings = build_confidential_hosted_settings(cfg, &spec.claim_uid)?;
    let tokens = HostedTokens {
        binding: spec.daemon_token.clone(),
        credential: Some(spec.daemon_token.clone()),
        egress: Some(spec.egress_token.clone()),
        inline_binding: None,
        target_state_disk_bytes: None,
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("confidential hosted daemon tokens"))?;

    let paths = PodPaths {
        artifact_root: cfg.runtime_root.join("artifacts"),
        artifact_lock: cfg.runtime_root.join("artifacts.lock"),
        state_volume: engine_root.clone(),
        image_disk: cfg.image_disk_dir.clone(),
        run_directory,
        cw_runtime_lock: cfg.runtime_root.join("cw-runtime.lock.json"),
        hosted: super::super::hosted::HostedPaths {
            binding_tls_roots: cfg.binding_tls_roots_dir.clone(),
            ..super::super::hosted::HostedPaths::default()
        },
        ..PodPaths::default()
    };

    let (runner, catalog) = init_metal_hosted_runner(
        &engine_root,
        &paths,
        cfg.pre_admitted_runtime.as_ref(),
        false,
    )
    .await?;

    let (image_disk, hosted_workspace_init) = if workspace_mode {
        let pod_settings = PodSettings {
            vcpus: vcpus_u8,
            memory_mib: spec.memory_mib,
            state_disk_bytes: u64::from(spec.disk_gib) * 1024 * 1024 * 1024,
            root_disk_bytes: super::super::settings::DEFAULT_ROOT_DISK_BYTES,
            docker_disk_bytes: Some(crate::state::DEFAULT_DOCKER_DISK_BYTES),
            workspace_image: cfg.workspace_image.clone(),
            image_source,
            platform_peers: cfg.platform_peers.clone(),
            udp_peers: Vec::new(),
            vm_state: super::super::settings::VmState::New,
            egress_mode: EgressMode::Broker,
            workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Systemd,
            restore_generation: None,
            runtime_image_digest: None,
            oci_pull_only: false,
            workspace_block_device: Some(workspace_block_device.clone()),
            migration_generation: None,
            migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
            migration_peer_cert_sha256: None,
        };
        let image = admit_published_image(
            &pod_settings,
            &paths,
            &cfg.image_disk_id,
            &cfg.image_disk_build_id,
        )?;
        (
            Some(image.attachment(&paths.image_disk)),
            Some(pod_settings.workspace_init),
        )
    } else {
        (None, None)
    };

    let kbs_peer = extract_kbs_peer_from_init_data(&parsed_init_data);
    let platform_peers = build_confidential_platform_peers(&cfg.platform_peers, kbs_peer);
    let network_policy = CompiledPolicy::locked_with_platform_peers(&platform_peers)?;

    let mut running = runner
        .start_confidential_snp(ConfidentialSnpLaunchRequest {
            vm_id: POD_VM_ID,
            generation: next_generation(&engine_root)?,
            vsock_cid: vsock_cid(POD_VM_ID),
            daemon_vsock_port: DAEMON_VSOCK_PORT,
            vcpus: vcpus_u8,
            memory_mib: spec.memory_mib,
            workspace_block_device,
            init_data_path: spec.init_data_path.clone(),
            cw_runtime_catalog_generation: catalog,
            image_disk,
            hosted_workspace_init,
            docker_data_disk: workspace_mode,
            network_policy,
            udp_peers: Vec::new(),
        })
        .await?;
    crate::runner::confidential::emit_confidential_boot_stage_marker("confidential_vm_boot");

    let cw_binary = fs::canonicalize(&cfg.cw_binary)?;
    if let Err(error) = running.start_network_worker(&cw_binary, BOOT_TIMEOUT).await {
        running.log_boot_diagnostics("start-network-worker");
        let _ = running.stop(STOP_TIMEOUT).await;
        return Err(error.into());
    }
    let stage_observer = running.spawn_boot_stage_observer(CONFIDENTIAL_BOOT_TIMEOUT);

    if workspace_mode {
        if let Err(error) = running
            .send_hosted_with_timeout(
                &HostedMessage::Settings(hosted_settings),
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
            .send_hosted_with_timeout(&HostedMessage::Tokens(tokens), CONFIDENTIAL_BOOT_TIMEOUT)
            .await
        {
            stage_observer.abort();
            running.log_boot_diagnostics("send-hosted-tokens");
            let _ = running.stop(STOP_TIMEOUT).await;
            return Err(error.into());
        }
    }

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
            let _ = running.stop(STOP_TIMEOUT).await;
            return Err(error.into());
        }
    };
    if stage.is_failure() {
        running.log_boot_diagnostics("guest-failed");
        let _ = running.stop(STOP_TIMEOUT).await;
        return Err(PodRuntimeError::GuestFailed(format!("{stage:?}")));
    }

    running.clear_boot_diagnostics();
    eprintln!(
        "metal-hosted-timing: phase=confidential-boot vm_id={} workspace_mode={} total_ms={}",
        spec.vm_id,
        workspace_mode,
        t_boot.elapsed().as_millis(),
    );
    Ok(MetalHostedConfidentialVm { running })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sample_init_data_toml(kbs_url: &str) -> String {
        format!(
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\
codewire_kbs_url = \"{kbs_url}\"\n\
codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nTEST\\n-----END CERTIFICATE-----\"\n\
codewire_workspace_storage_key_id = \"3d6bb495-efac-419f-bf3a-91696e7c7ca4\"\n\
codewire_workspace_storage_manifest_tag = \"sha256-0000000000000000000000000000000000000000000000000000000000000000\"\n\
codewire_workspace_binding_url = \"https://binding.example.test:8087\"\n\
codewire_measured_binding_roots = \"-----BEGIN CERTIFICATE-----\\nROOT\\n-----END CERTIFICATE-----\"\n\
codewire_cw_runtime_catalog_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n"
        )
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn ensure_confidential_workspace_disk_creates_preserves_and_rejects_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine_root = ensure_private_dir(&dir.path().join("vm")).expect("engine root");

        let disk = ensure_confidential_workspace_disk(&engine_root, 2).expect("create disk");
        let meta = fs::metadata(&disk).expect("disk metadata");
        assert_eq!(meta.len(), 2 * 1024 * 1024 * 1024);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let ino = meta.ino();

        // Second call preserves the existing ciphertext file untouched.
        let disk_again = ensure_confidential_workspace_disk(&engine_root, 2).expect("reuse disk");
        assert_eq!(disk_again, disk);
        assert_eq!(fs::metadata(&disk_again).expect("meta again").ino(), ino);

        // Symlink at the workspace disk path must fail closed (O_NOFOLLOW / ELOOP).
        let sym_root = ensure_private_dir(&dir.path().join("sym")).expect("sym root");
        let state_dir = ensure_private_dir(&sym_root.join("state")).expect("state dir");
        std::os::unix::fs::symlink(&disk, state_dir.join(CONFIDENTIAL_WORKSPACE_DISK_FILENAME))
            .expect("symlink");
        assert!(ensure_confidential_workspace_disk(&sym_root, 2).is_err());

        // Mode drift away from 0600 must fail closed.
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(ensure_confidential_workspace_disk(&engine_root, 2).is_err());
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o600)).expect("restore 0600");
        assert!(ensure_confidential_workspace_disk(&engine_root, 2).is_ok());

        // Mismatched VM UID ownership must fail closed.
        let wrong_uid = meta.uid().wrapping_add(1);
        assert!(verify_existing_confidential_workspace_disk(&disk, wrong_uid).is_err());

        // Exact requested disk_gib (e.g. 8 GiB) is preserved without clamping,
        // and disk_gib == 0 fails closed.
        let eight_gib_root = ensure_private_dir(&dir.path().join("vm-8g")).expect("8g root");
        let eight_gib_disk =
            ensure_confidential_workspace_disk(&eight_gib_root, 8).expect("create 8g disk");
        assert_eq!(
            fs::metadata(&eight_gib_disk).expect("8g meta").len(),
            8 * 1024 * 1024 * 1024
        );
        let zero_root = ensure_private_dir(&dir.path().join("vm-0g")).expect("0g root");
        assert!(ensure_confidential_workspace_disk(&zero_root, 0).is_err());
    }

    #[test]
    fn validate_init_data_bytes_checks_digest_and_extracts_kbs_peer() {
        let raw = sample_init_data_toml("https://10.44.88.99:8080");
        let digest = sha256_hex(raw.as_bytes());
        let parsed = validate_init_data_bytes(raw.as_bytes(), &digest).expect("valid init_data");
        let peer = extract_kbs_peer_from_init_data(&parsed).expect("ipv4 kbs peer");
        assert_eq!(peer, "10.44.88.99:8080".parse().expect("socket addr"));

        let base = vec!["10.44.76.238:8089".parse().expect("peer"), peer];
        let merged = build_confidential_platform_peers(&base, Some(peer));
        assert_eq!(merged.len(), 2);

        // Tampered digest must fail closed.
        let bad_digest = "0".repeat(64);
        assert!(validate_init_data_bytes(raw.as_bytes(), &bad_digest).is_err());
    }

    #[test]
    fn build_confidential_hosted_settings_strips_inline_binding_pubkey() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = MetalHostedGuestConfig {
            runtime_root: dir.path().to_path_buf(),
            cw_binary: dir.path().join("cw"),
            image_disk_dir: dir.path().join("image"),
            workspace_image: "codewire/workspace:latest".into(),
            image_disk_id: "disk-1".into(),
            image_disk_build_id: "build-1".into(),
            platform_peers: Vec::new(),
            binding_tls_roots_dir: dir.path().join("roots"),
            hosted_env: BTreeMap::from([
                (
                    "CODEWIRE_EGRESS_STREAM_ADDR".into(),
                    "10.44.76.238:8089".into(),
                ),
                (
                    codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV.into(),
                    "true".into(),
                ),
            ]),
            oci_mirror_addr: None,
            pre_admitted_runtime: None,
            inline_binding_pubkey: Some("a".repeat(64)),
            disk_rate_limiter: None,
            hotplug_volumes_dir: None,
            host_tailnet_enabled: true,
            use_wirevm: false,
        };
        let settings =
            build_confidential_hosted_settings(&cfg, "claim-uid-1").expect("confidential settings");
        assert!(
            !settings
                .environment
                .contains_key(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
        );
        assert!(
            !settings
                .environment
                .contains_key(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV)
        );
        assert_eq!(
            settings
                .environment
                .get("CODEWIRE_POD_UID")
                .map(String::as_str),
            Some("claim-uid-1")
        );
        cfg.inline_binding_pubkey = None;
        cfg.host_tailnet_enabled = false;
        cfg.hosted_env
            .remove(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV);
        assert_eq!(
            build_confidential_hosted_settings(&cfg, "claim-uid-1")
                .expect("settings without pubkey")
                .environment,
            settings.environment
        );
    }
}
