//! Live confidential AMD SEV-SNP guest early-boot sequence (`For #76`).
//!
//! Dispatched from PID 1 (`guest::run_init`) when `/proc/cmdline` carries the
//! exact token `codewire.confidential=1`:
//! 1. Reads and validates the unmodified `CWINITDT` (`CWINITD1`-framed)
//!    `init_data` TOML whose SHA-256 is bound into AMD SP `HOST_DATA`.
//! 2. Requires `codewire_cw_runtime_catalog_sha256` inside measured `init_data`
//!    and mounts/verifies `CWRUNTM1` strictly against that measured hash (never
//!    trusting unmeasured `CWSEED1` for any executable, CA root, URL, or key).
//! 3. Starts the guest vsock network agent (`eth0` -> host `cw __native-network-worker`)
//!    so the guest can dial `init_data.kbs_url` over L4 TCP passthrough.
//! 4. Performs Trustee KBS RCAR v0 attestation via `/dev/sev-guest` and
//!    unwraps the schema-3/profile-1 `StorageManifest` + 32-byte master key
//!    strictly inside guest RAM (`CliKbsTransport` handles only public JSON and
//!    JWE ciphertext, pinned exclusively to `init_data.kbs_ca_pem`).
//! 5. Unlocks or initializes the raw `CWCONFWS` Block PVC with crash-tolerant
//!    dual-slot HMAC-SHA256 `COCOPV` metadata, `dm-integrity` (`hmac(sha256)`),
//!    `dm-crypt` (`capi:xts(aes)-plain64`), and pure-Rust ext4 formatting on
//!    first boot.
//! 6. Provides [`apply_measured_overrides`] so untrusted host `HostedSettings`
//!    can never redirect `CODEWIRE_WORKSPACE_BINDING_URL`, inject rogue CA
//!    roots, or suppress in-guest WireGuard (`CODEWIRE_TAILNET_HOST_TERMINATED`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    CONTROL_PATH, CW_RUNTIME_DISK_SERIAL, CW_RUNTIME_SOURCE, DEV_PATH, DISK_DISCOVERY_TIMEOUT,
    NETWORK_NAMESPACE_PATH, PLATFORM_NETWORK_NAMESPACE_PATH, SEED_DISK_SERIAL, STATE_MOUNT_PATH,
    SYS_BLOCK_PATH, WORKSPACE_PATH, create_dir, create_state_layout,
    finish_confidential_hosted_boot, hosted, hosted_oci, image_attach,
    initialize_live_cw_runtime_measured, mount_cw_runtime_catalog, mount_fs,
    mount_unified_root_generation, mount_workspace_cgroups, read_seed_file, record_boot_stage,
    root_lower_path, spawn_boot_network, start_boot_progress, systemd_init, validate_block_device,
    wait_for_disk_by_serial, write_durable,
};
use crate::confidential::dm_ioctl::DmControl;
use crate::confidential::init_data::{
    ConfidentialInitData, INIT_DATA_DISK_HEADER_LEN, MAX_INIT_DATA_BYTES, decode_init_data_disk,
};
use crate::confidential::kbs::{KbsError, KbsHttpResponse, KbsSession, KbsTransport};
use crate::confidential::mkfs_ext4::format_ext4;
use crate::confidential::sev_guest::{SnpAttestationReport, fetch_snp_report};
use crate::confidential::storage::{
    DATA_OFFSET_BYTES, DM_SECTOR_BYTES, DerivedVolumeKeys, METADATA_OFFSET_BYTES,
    METADATA_SLOT_BYTES, METADATA_SLOT_COUNT, StorageManifest, VolumeMetadataRecord,
};
use crate::confidential::{CONFIDENTIAL_WORKSPACE_DISK_SERIAL, INIT_DATA_DISK_SERIAL};
use crate::hosted_control::HostedSettings;
use crate::image_disk::{IMAGE_DISK_MOUNT, IMAGE_DISK_SERIAL};
use crate::workspace_plan::WorkspacePlan;
use crate::{GuestBootStage, Seed, Sha256Value};

/// Exact kernel command-line marker selecting the confidential SEV-SNP boot path.
pub(super) const CONFIDENTIAL_CMDLINE_TOKEN: &str = "codewire.confidential=1";

/// Linux `BLKGETSIZE64` ioctl number (`_IOR(0x12, 114, size_t)`).
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;
/// Linux `BLKFLSBUF` ioctl number (`_IO(0x12, 97)`).
const BLKFLSBUF: libc::Ioctl = 0x1261 as libc::Ioctl;
/// Linux `dm-integrity` on-disk superblock magic (`drivers/md/dm-integrity.c`).
const DM_INTEGRITY_SB_MAGIC: [u8; 8] = *b"integrt\0";
/// Byte offset of `le64 provided_data_sectors` inside `struct superblock`.
const DM_INTEGRITY_PROVIDED_SECTORS_OFFSET: usize = 16;

/// Measured binding trust root filename installed into `HostedSettings`
/// (must match `codewire_daemon_proto::WORKSPACE_BINDING_TLS_ROOTS_FILE`).
const MEASURED_BINDING_ROOTS_FILENAME: &str = "ca.crt";
const WORKSPACE_BINDING_URL_ENV: &str = "CODEWIRE_WORKSPACE_BINDING_URL";
#[cfg(test)]
const SANDBOX_API_PROXY_ENV: &str = "CODEWIRE_SANDBOX_API_PROXY";

/// Strict allowlist of untrusted host-delivered `HostedSettings.environment`
/// keys permitted into a confidential AMD SEV-SNP guest daemon.
///
/// Only non-authoritative broker-mode routing and Pod identity hints pass
/// through; security-critical keys (`CODEWIRE_INLINE_BINDING_PUBKEY`,
/// `CODEWIRE_PREBOOT_STANDBY`, `CODEWIRE_WORKSPACE_SHIM_ADDR`,
/// `CODEWIRE_TAILNET_HOST_TERMINATED`, `CODEWIRE_SANDBOX_API_PROXY`, `HOME`,
/// `USER`, and any unknown key) are stripped before measured `init_data`
/// anchors are inserted.
const CONFIDENTIAL_ALLOWED_HOSTED_ENVIRONMENT_NAMES: [&str; 7] = [
    "CODEWIRE_API_ADDR",
    "CODEWIRE_CLUSTER_DNS_IP",
    "CODEWIRE_DERP_ADDR",
    "CODEWIRE_EGRESS_STREAM_ADDR",
    "CODEWIRE_MESH_ADDR",
    "CODEWIRE_POD_UID",
    "CODEWIRE_WORKSPACE_BINDING_ADDR",
];

/// Returns `true` iff the kernel command line contains the exact token
/// `codewire.confidential=1`.
#[must_use]
pub(super) fn is_confidential_cmdline(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|token| token == CONFIDENTIAL_CMDLINE_TOKEN)
}

#[derive(Debug, Serialize)]
struct KbsProxyRequest<'a> {
    method: &'static str,
    url: &'a str,
    ca_pem: &'a str,
    cookie: Option<&'a str>,
    body: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct KbsProxyResponse {
    status: u16,
    cookie: Option<String>,
    body: String,
}

/// [`KbsTransport`] backed by the measured `cw __confidential-kbs-request`
/// subcommand from `CWRUNTM1`, keeping `codewire-vmm-guest-probe` zero-`cc`
/// while pinning TLS exclusively to `init_data.kbs_ca_pem`.
pub struct CliKbsTransport {
    cw_binary: PathBuf,
    ca_pem: String,
    network_namespace: Option<PathBuf>,
}

impl CliKbsTransport {
    #[must_use]
    pub fn new(cw_binary: PathBuf, ca_pem: String) -> Self {
        Self {
            cw_binary,
            ca_pem,
            network_namespace: None,
        }
    }

    #[must_use]
    pub fn new_in_netns(cw_binary: PathBuf, ca_pem: String, network_namespace: PathBuf) -> Self {
        Self {
            cw_binary,
            ca_pem,
            network_namespace: Some(network_namespace),
        }
    }

    fn execute(
        &self,
        stage: &'static str,
        method: &'static str,
        url: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> Result<KbsHttpResponse, KbsError> {
        let payload = serde_json::to_vec(&KbsProxyRequest {
            method,
            url,
            ca_pem: &self.ca_pem,
            cookie,
            body,
        })
        .map_err(|source| KbsError::Json { stage, source })?;

        let netns = self
            .network_namespace
            .as_deref()
            .map(|path| {
                File::open(path).map_err(|err| KbsError::Transport {
                    stage,
                    message: format!("open workspace network namespace {}: {err}", path.display()),
                })
            })
            .transpose()?;

        let mut command = Command::new(&self.cw_binary);
        command
            .arg("__confidential-kbs-request")
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(netns_file) = netns.as_ref() {
            let netns_fd = netns_file.as_raw_fd();
            // SAFETY: `pre_exec` performs only async-signal-safe `setns` into
            // the workspace network namespace fd owned by `netns` until `spawn`
            // returns.
            unsafe {
                command.pre_exec(move || {
                    if libc::setns(netns_fd, libc::CLONE_NEWNET) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().map_err(|err| KbsError::Transport {
            stage,
            message: format!("spawn cw __confidential-kbs-request: {err}"),
        })?;
        drop(netns);

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&payload)
                .map_err(|err| KbsError::Transport {
                    stage,
                    message: format!("write KBS proxy request: {err}"),
                })?;
        }
        let output = child
            .wait_with_output()
            .map_err(|err| KbsError::Transport {
                stage,
                message: format!("wait for cw __confidential-kbs-request: {err}"),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(KbsError::Transport {
                stage,
                message: format!(
                    "cw __confidential-kbs-request exited {}: {}",
                    output.status,
                    stderr.trim()
                ),
            });
        }
        let parsed: KbsProxyResponse = serde_json::from_slice(&output.stdout)
            .map_err(|source| KbsError::Json { stage, source })?;
        Ok(KbsHttpResponse {
            status: parsed.status,
            cookie: parsed.cookie,
            body: parsed.body.into_bytes(),
        })
    }
}

impl KbsTransport for CliKbsTransport {
    fn post_json(
        &mut self,
        url: &str,
        cookie: Option<&str>,
        body: &[u8],
    ) -> Result<KbsHttpResponse, KbsError> {
        let body_str = std::str::from_utf8(body).map_err(|err| KbsError::Transport {
            stage: "post-json",
            message: format!("KBS request body is not UTF-8: {err}"),
        })?;
        self.execute("post-json", "POST", url, cookie, Some(body_str))
    }

    fn get(&mut self, url: &str, cookie: &str) -> Result<KbsHttpResponse, KbsError> {
        self.execute("get", "GET", url, Some(cookie), None)
    }
}

/// Validates an unmeasured `CWSEED1` seed for confidential AMD SEV-SNP boot
/// and returns a stripped framing-only [`Seed`] containing solely non-security
/// host-guest vsock framing metadata (`vm_id`, `generation`,
/// `daemon_vsock_port`, `auth_token`, `hosted`, `docker_data_disk`).
///
/// Fails closed if the untrusted host attempts to inject an egress CA root,
/// managed credential client selection, or credential placeholders through
/// unmeasured `CWSEED1`.
pub fn validate_and_strip_confidential_seed(seed: &Seed) -> Result<Seed> {
    ensure!(
        seed.egress_ca().is_none(),
        "unmeasured CWSEED1 egress_ca is forbidden in confidential SEV-SNP mode"
    );
    ensure!(
        seed.managed_credential_clients() == codewire_access::ManagedCredentialClients::default(),
        "unmeasured CWSEED1 managed_credential_clients are forbidden in confidential SEV-SNP mode"
    );
    ensure!(
        seed.credential_placeholders().entries().is_empty(),
        "unmeasured CWSEED1 credential_placeholders are forbidden in confidential SEV-SNP mode"
    );
    let mut framing = Seed::new(
        seed.vm_id(),
        seed.generation(),
        seed.daemon_vsock_port(),
        seed.auth_token(),
    )
    .context("construct confidential framing-only seed")?;
    if seed.hosted() {
        framing = framing.with_hosted();
    }
    if seed.docker_data_disk() {
        framing = framing.with_docker_data_disk();
    }
    Ok(framing)
}

/// Enforces measured `init_data` trust anchors onto untrusted host-delivered
/// [`HostedSettings`] using a strict allowlist.
///
/// The untrusted host can never redirect `CODEWIRE_WORKSPACE_BINDING_URL`,
/// inject additional TLS roots, enable host-terminated tailnet, point the
/// guest daemon at a host sandbox API proxy or shim, or inject arbitrary
/// environment variables such as `CODEWIRE_INLINE_BINDING_PUBKEY`,
/// `CODEWIRE_PREBOOT_STANDBY`, `HOME`, or `USER`.
pub fn apply_measured_overrides(settings: &mut HostedSettings, init_data: &ConfidentialInitData) {
    settings
        .environment
        .retain(|key, _| CONFIDENTIAL_ALLOWED_HOSTED_ENVIRONMENT_NAMES.contains(&key.as_str()));
    settings.environment.insert(
        WORKSPACE_BINDING_URL_ENV.to_owned(),
        init_data.binding_url.clone(),
    );
    settings.environment.insert(
        codewire_daemon_proto::WORKSPACE_MEASURED_BINDING_ROOTS_ENV.to_owned(),
        init_data.measured_binding_roots.clone(),
    );
    settings.environment.insert(
        codewire_daemon_proto::WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV.to_owned(),
        init_data.environment_id.to_string(),
    );
    settings.binding_tls_roots.clear();
    settings.binding_tls_roots.insert(
        MEASURED_BINDING_ROOTS_FILENAME.to_owned(),
        init_data.measured_binding_roots.clone(),
    );
    settings.coordinator_extra_roots.clear();
}

/// Result of unlocking or initializing the confidential `CWCONFWS` volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockedConfidentialStorage {
    pub integrity_mapper: String,
    pub crypt_mapper: String,
    pub crypt_device_path: PathBuf,
    pub data_sectors: u64,
    pub freshly_formatted: bool,
}

/// Runs the confidential AMD SEV-SNP early-boot sequence from PID 1.
pub(super) fn run(cmdline: &str) -> Result<()> {
    let init_data_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        INIT_DATA_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )
    .context("locate confidential init_data disk (CWINITDT)")?;
    let workspace_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        CONFIDENTIAL_WORKSPACE_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )
    .context("locate confidential workspace block device (CWCONFWS)")?;
    ensure!(
        init_data_device != workspace_device,
        "CWINITDT and CWCONFWS must be distinct block devices"
    );
    validate_block_device(&init_data_device)?;
    validate_block_device(&workspace_device)?;

    let init_data = read_init_data_device(&init_data_device)?;
    // Verify CWINITDT against the AMD Secure Processor's hardware-bound
    // HOST_DATA before trusting any init_data field, mounting CWRUNTM1, or
    // executing any binary from it.
    verify_init_data_host_data(&init_data, || fetch_snp_report([0u8; 64]))
        .context("verify CWINITDT against AMD SEV-SNP hardware HOST_DATA")?;
    let expected_catalog_hex = init_data
        .cw_runtime_catalog_sha256
        .as_deref()
        .context("measured init_data must pin codewire_cw_runtime_catalog_sha256")?;
    let expected_catalog_sha = Sha256Value::parse_hex(expected_catalog_hex)
        .context("parse measured codewire_cw_runtime_catalog_sha256")?;

    // Ephemeral in-RAM state mount until the encrypted workspace is unlocked.
    create_dir(Path::new(STATE_MOUNT_PATH), 0o700)?;
    mount_fs(
        "tmpfs",
        STATE_MOUNT_PATH,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0700,size=16m",
    )
    .context("mount confidential in-memory state tmpfs")?;
    create_dir(Path::new(CONTROL_PATH), 0o700)?;
    record_boot_stage("state-mounted")?;
    mount_workspace_cgroups()?;
    record_boot_stage("cgroups-ready")?;

    // Discover CWSEED1 (host-guest vsock framing only; never trusted for any
    // binary hash, CA root, URL, or key) and CWRUNTM1 (verified strictly
    // against measured `init_data.cw_runtime_catalog_sha256`).
    let seed_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        SEED_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )
    .context("locate confidential vsock framing seed disk (CWSEED1)")?;
    let cw_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        CW_RUNTIME_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )
    .context("locate sealed cw-runtime disk (CWRUNTM1)")?;
    ensure!(
        seed_device != init_data_device
            && seed_device != workspace_device
            && cw_device != init_data_device
            && cw_device != workspace_device
            && cw_device != seed_device,
        "confidential boot disks must all be distinct"
    );
    validate_block_device(&seed_device)?;
    validate_block_device(&cw_device)?;

    let raw_seed = read_seed_file(&seed_device)?;
    let seed = validate_and_strip_confidential_seed(&raw_seed)?;
    let cw_catalog = mount_cw_runtime_catalog(&cw_device, expected_catalog_sha, true)?;
    let active_cw = cw_catalog.active().map_err(anyhow::Error::msg)?;
    let cw_binary = Path::new(CW_RUNTIME_SOURCE)
        .join(&active_cw.payload.sha256)
        .join("cw");

    create_dir(Path::new("/run/codewire"), 0o700)?;
    start_boot_progress(&seed, GuestBootStage::ConfidentialInitVerified)?;
    // Initialize hosted egress mode from the measured kernel command line
    // before spawning the boot network so broker-mode confidential guests
    // isolate `eth0` in `/run/codewire/netns/platform`, enable child-netns
    // vsock isolation, and leave `/run/codewire/netns/workspace` free of
    // `eth0` for `configure_isolated_workspace()`.
    hosted::init_mode_from_command_line(cmdline)?;
    let mut network_agent = spawn_boot_network()?;
    network_agent
        .wait_for_host()
        .context("wait for host network worker before confidential KBS attestation")?;
    let (_, dns_gateway) = hosted::eth0();
    create_dir(Path::new("/etc"), 0o755)?;
    write_durable(
        Path::new("/etc/resolv.conf"),
        format!("nameserver {dns_gateway}\noptions timeout:2 attempts:3\n").as_bytes(),
        0o444,
    )
    .context("publish confidential guest resolver configuration")?;

    record_boot_stage("confidential-kbs-attesting")?;
    let kbs_netns = select_kbs_netns(hosted::broker());
    let transport = CliKbsTransport::new_in_netns(
        cw_binary,
        init_data.kbs_ca_pem.clone(),
        PathBuf::from(kbs_netns),
    );
    let mut kbs = KbsSession::attest_snp(transport, &init_data, |report_data| {
        fetch_snp_report(report_data).map_err(|err| KbsError::Report(err.to_string()))
    })
    .context("attest SEV-SNP guest to Trustee KBS")?;
    let attestation_receipt = kbs.take_attestation_receipt();

    let manifest_bytes = kbs
        .get_resource(&init_data.storage_manifest_resource_path())
        .context("fetch confidential storage manifest from Trustee KBS")?;
    let key_resource = init_data.storage_key_resource_path();
    let expected_key_uri = format!("kbs:///{key_resource}");
    let (manifest, manifest_digest) = StorageManifest::parse_and_validate(
        manifest_bytes.as_slice(),
        &init_data.storage_manifest_tag,
        &expected_key_uri,
    )
    .context("validate confidential storage manifest")?;

    let raw_key = kbs
        .get_resource(&key_resource)
        .context("fetch confidential storage master key from Trustee KBS")?;
    let master_key = manifest
        .verify_master_key(raw_key.as_slice())
        .context("verify confidential storage master key digest")?;
    let keys = DerivedVolumeKeys::derive(&master_key, &manifest);

    record_boot_stage("confidential-storage-unlocking")?;
    let dm = DmControl::open().context("open /dev/mapper/control")?;
    let unlocked =
        unlock_or_initialize_storage(&workspace_device, &manifest, manifest_digest, &keys, &dm)?;
    let crypt_source = unlocked
        .crypt_device_path
        .to_str()
        .context("confidential crypt mapper path is not UTF-8")?;

    let Some(verity) = init_data.workspace_verity.clone() else {
        // Attestation & confidential-storage probe mode (no workspace image):
        // mount the unlocked dm-crypt+dm-integrity filesystem at /workspace,
        // signal terminal readiness, and wait cleanly for poweroff.
        create_dir(Path::new(WORKSPACE_PATH), 0o755)?;
        mount_fs(
            crypt_source,
            WORKSPACE_PATH,
            "ext4",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME,
            "errors=remount-ro,inode_readahead_blks=0",
        )
        .context("mount encrypted confidential workspace at /workspace")?;
        record_boot_stage("daemon-started")?;
        super::image_build::wait_until_ready_served();
        return Ok(());
    };

    // Fetch the per-boot attested WorkspaceBindingService (:8087) secret from
    // Trustee KBS inside SEV-SNP RAM so the untrusted host container never
    // holds any workspace-binding credential.
    let raw_binding_secret = kbs
        .get_resource(&init_data.binding_secret_resource_path())
        .context("fetch confidential attested binding secret from Trustee KBS")?;
    let binding_secret: [u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES] =
        raw_binding_secret.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "confidential attested binding secret must be {} bytes",
                codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES
            )
        })?;
    let attested_binding_token = zeroize::Zeroizing::new(
        codewire_daemon_proto::format_confidential_attested_binding_token(
            &init_data.environment_id.to_string(),
            &binding_secret,
        ),
    );
    drop(raw_binding_secret);

    // Full confidential hosted workspace mode:
    // 1. Replace the early in-RAM tmpfs at /state with the unlocked encrypted
    //    and authenticated dm-crypt+dm-integrity volume so /workspace,
    //    /home/codewire, rootfs overlay upper, and Docker layers all live on
    //    authenticated encrypted storage. Disable ext4 inode-table readahead
    //    so prefetching past the end of a group's inode table never touches
    //    unwritten dm-integrity sectors.
    unmount_early_state_tmpfs()?;
    mount_fs(
        crypt_source,
        STATE_MOUNT_PATH,
        "ext4",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME,
        "errors=remount-ro,inode_readahead_blks=0",
    )
    .context("mount encrypted confidential volume at /state")?;
    create_dir(Path::new(CONTROL_PATH), 0o700)?;
    record_boot_stage("confidential-storage-mounted")?;

    // 2. Discover CWIMAGE1, activate read-only dm-verity verified against
    //    measured init_data.workspace_verity, and mount at /image.
    record_boot_stage("confidential-image-verifying")?;
    let image_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        IMAGE_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )
    .context("locate confidential workspace image disk (CWIMAGE1)")?;
    ensure!(
        image_device != init_data_device
            && image_device != workspace_device
            && image_device != seed_device
            && image_device != cw_device,
        "CWIMAGE1 must be distinct from every other confidential disk"
    );
    validate_block_device(&image_device)?;
    let image_backing = image_device
        .to_str()
        .context("CWIMAGE1 device path is not UTF-8")?;
    let verity_name = "cw-conf-image";
    let verity_params = verity.dm_verity_params(image_backing);
    dm.create_and_activate_readonly(
        verity_name,
        "CW-CONF-VERITY",
        verity.data_sectors(),
        "verity",
        &verity_params,
    )
    .context("activate dm-verity over confidential CWIMAGE1")?;
    image_attach::mount_verified_device(Path::new("/dev/mapper/cw-conf-image"), &verity.root_hash)?;

    // 3. Mount unified root generation on encrypted /state and publish
    //    measured CWRUNTM1 (verified strictly against init_data). Untrusted
    //    CWSEED1 must never enable Docker or alter root capabilities here.
    mount_unified_root_generation(&verity.root_hash)?;
    record_boot_stage("root-mounted")?;
    create_state_layout()?;
    if let Some(cache) =
        initialize_live_cw_runtime_measured(&seed, expected_catalog_sha, &cw_catalog)?
    {
        drop(cache);
    }

    // 4. Start the hosted control listener BEFORE resolving workspace init so
    //    `hosted::configured_workspace_init()` reflects the measured kernel
    //    command line (`codewire.workspace_init=systemd|image`), then derive
    //    WorkspacePlan from the dm-verity-verified image disk and hand off into
    //    the hosted daemon supervision loop with measured init_data overrides
    //    enforced on HostedSettings.
    let hosted = hosted::start_confidential(
        &seed,
        init_data,
        attestation_receipt,
        attested_binding_token,
    )?;
    let verity_root_sha = Sha256Value::parse_hex(&verity.root_hash)
        .context("parse measured workspace verity root hash")?;
    let lower_path = Path::new(root_lower_path());
    let config_bytes = read_or_default_confidential_oci_config(
        Path::new(IMAGE_DISK_MOUNT),
        lower_path,
        verity_root_sha,
    )?;
    let labels = hosted_oci::extract_oci_labels(&config_bytes);
    systemd_init::configure_hosted_workspace_init(lower_path, labels.as_ref());
    let plan =
        WorkspacePlan::from_confidential_verified_disk(verity_root_sha, &config_bytes, lower_path)
            .context("derive workspace plan from dm-verity-verified confidential image disk")?;
    let plan = systemd_init::finalize_setup_plan_for_boot(true, lower_path, plan)?;

    finish_confidential_hosted_boot(&seed, plan, hosted, network_agent)
}

/// Reads `/image/config.json` from the `dm-verity`-verified image disk when
/// present, or synthesizes the canonical Codewire `linux/amd64` workspace OCI
/// configuration when the published `workspace-disk` ext4 carries only
/// `/lower` + `/rootfs.complete` (its `config.json` lives beside `image.raw`
/// outside the ext4 image). Any non-`NotFound` error (symlink, oversized file,
/// `dm-verity` I/O failure) fails closed.
fn read_or_default_confidential_oci_config(
    image_dir: &Path,
    lower_dir: &Path,
    verity_root_sha: Sha256Value,
) -> Result<Vec<u8>> {
    match hosted_oci::read_disk_oci_config(image_dir) {
        Ok(bytes) => Ok(bytes),
        Err(err)
            if err
                .root_cause()
                .downcast_ref::<io::Error>()
                .is_some_and(|io_err| io_err.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(default_confidential_workspace_oci_config(
                lower_dir,
                verity_root_sha,
            ))
        }
        Err(err) => Err(err),
    }
}

fn default_confidential_workspace_oci_config(
    lower_dir: &Path,
    verity_root_sha: Sha256Value,
) -> Vec<u8> {
    let has_entrypoint = lower_dir.join("entrypoint.sh").is_file();
    let mut cfg = serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": [format!("sha256:{verity_root_sha}")],
        },
        "config": {
            "User": "codewire",
            "WorkingDir": "/home/codewire",
            "Env": [
                "DEBIAN_FRONTEND=noninteractive",
                "SHELL=/bin/bash",
                "LANG=en_US.UTF-8",
                "GOPATH=/home/codewire/go",
                "PROTOC=/opt/protoc/bin/protoc",
                "CARGO_HOME=/home/codewire/.cargo",
                "NPM_CONFIG_PREFIX=/home/codewire/.npm-global",
                "CLAUDE_CODE_NO_FLICKER=1",
                "container=oci",
                "PATH=/home/codewire/.npm-global/bin:/home/codewire/.local/bin:/opt/codewire/agents/upgrade:/opt/codewire/agents/npm/bin:/opt/codewire/agents/bin:/home/codewire/.cargo/bin:/home/codewire/rust/bin:/opt/protoc/bin:/usr/local/go/bin:/home/codewire/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            ],
            "Cmd": ["sleep", "infinity"],
        }
    });
    if has_entrypoint {
        cfg["config"]["Entrypoint"] = serde_json::json!(["/entrypoint.sh"]);
    }
    serde_json::to_vec(&cfg).expect("serialize default confidential workspace OCI config")
}

fn unmount_early_state_tmpfs() -> Result<()> {
    let target = std::ffi::CString::new(STATE_MOUNT_PATH).context("encode /state path")?;
    // SAFETY: `target` is a valid NUL-terminated path pointing to the early
    // confidential tmpfs mount.
    let rc = unsafe { libc::umount2(target.as_ptr(), 0) };
    ensure!(
        rc == 0,
        "unmount early confidential tmpfs at {STATE_MOUNT_PATH}: {}",
        io::Error::last_os_error()
    );
    Ok(())
}

fn read_init_data_device(device: &Path) -> Result<ConfidentialInitData> {
    let file = File::open(device).context("open CWINITDT block device")?;
    let max_disk_read =
        (INIT_DATA_DISK_HEADER_LEN + MAX_INIT_DATA_BYTES).next_multiple_of(4096) as u64;
    let mut buf = Vec::new();
    file.take(max_disk_read)
        .read_to_end(&mut buf)
        .context("read CWINITDT block device")?;
    let raw_toml = decode_init_data_disk(&buf).context("decode CWINITD1 disk framing")?;
    ConfidentialInitData::parse_raw(raw_toml).context("parse measured confidential init_data TOML")
}

fn block_device_size_bytes(file: &File) -> Result<u64> {
    let mut size: u64 = 0;
    // SAFETY: `file` is a validated Linux block device descriptor and
    // `BLKGETSIZE64` writes one `u64` byte length into `size`.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64, &mut size) };
    ensure!(
        rc == 0,
        "BLKGETSIZE64 failed on confidential block device: {}",
        io::Error::last_os_error()
    );
    Ok(size)
}

/// Unlocks an existing `COCOPV` volume or formats a fresh volume on first boot,
/// activating `dm-integrity` (`hmac(sha256)`) and `dm-crypt` (`aes-xts-plain64`).
pub fn unlock_or_initialize_storage(
    device_path: &Path,
    manifest: &StorageManifest,
    manifest_digest: [u8; 32],
    keys: &DerivedVolumeKeys,
    dm: &DmControl,
) -> Result<UnlockedConfidentialStorage> {
    let mut dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device_path)
        .context("open confidential workspace block device")?;
    let actual_bytes = block_device_size_bytes(&dev)?;
    let _backing_sectors = manifest
        .backing_sectors(actual_bytes)
        .context("validate confidential workspace block device size")?;

    let (slot0, slot1) = read_metadata_slots(&mut dev)?;
    let backing_str = device_path
        .to_str()
        .context("confidential workspace block device path is not UTF-8")?;
    let base_name = manifest.mapper_base_name();
    let integrity_name = format!("{base_name}-int");
    let crypt_name = format!("{base_name}-crypt");
    let integrity_dev = format!("/dev/mapper/{integrity_name}");
    let crypt_dev = PathBuf::from(format!("/dev/mapper/{crypt_name}"));
    let int_params = keys.dm_integrity_params(backing_str);
    let crypt_params = keys.dm_crypt_params(&integrity_dev);

    if let Some(existing) = select_valid_metadata(&slot0, &slot1, &keys.record_auth_key)? {
        existing
            .verify_identity(manifest, manifest_digest)
            .context("verify existing confidential volume metadata identity")?;
        ensure!(
            existing.data_sectors > 0 && existing.data_sectors.is_multiple_of(8),
            "recorded confidential data_sectors is invalid"
        );
        dm.create_and_activate(
            &integrity_name,
            &format!("CWINT-{}", manifest.protection.luks_uuid),
            existing.data_sectors,
            "integrity",
            int_params.as_str(),
        )
        .context("activate existing dm-integrity target")?;
        if let Err(err) = dm.create_and_activate(
            &crypt_name,
            &format!("CWCRYPT-{}", manifest.protection.luks_uuid),
            existing.data_sectors,
            "crypt",
            crypt_params.as_str(),
        ) {
            // Best-effort cleanup of integrity target when crypt activation fails.
            let _ = dm.remove(&integrity_name);
            return Err(err).context("activate existing dm-crypt target");
        }
        return Ok(UnlockedConfidentialStorage {
            integrity_mapper: integrity_name,
            crypt_mapper: crypt_name,
            crypt_device_path: crypt_dev,
            data_sectors: existing.data_sectors,
            freshly_formatted: false,
        });
    }

    // First boot: fail closed unless both metadata slots are completely zeroed
    // (never overwrite a corrupted or foreign volume!).
    ensure!(
        slot0.iter().all(|&b| b == 0) && slot1.iter().all(|&b| b == 0),
        "confidential volume metadata is non-zero but failed HMAC verification; refusing to format"
    );
    let _ = record_boot_stage("confidential-storage-formatting");

    // Probe-activate a 1-block (8-sector) dm-integrity target with recalculate
    // enabled so Linux writes a fresh SB_VERSION_2+ superblock with exact
    // `provided_data_sectors` and `SB_FLAG_RECALCULATING`.
    let int_fresh_params = keys.dm_integrity_fresh_params(backing_str);
    let probe_name = format!("{base_name}-int-init");
    dm.create_and_activate(
        &probe_name,
        &format!("CWINTINIT-{}", manifest.protection.luks_uuid),
        8,
        "integrity",
        int_fresh_params.as_str(),
    )
    .context("initialize fresh dm-integrity superblock")?;
    dm.remove(&probe_name)
        .context("detach temporary dm-integrity initialization target")?;

    let data_sectors = read_dm_integrity_provided_sectors(&mut dev)?;
    ensure!(
        data_sectors >= (crate::confidential::mkfs_ext4::MIN_EXT4_BYTES / DM_SECTOR_BYTES)
            && data_sectors.is_multiple_of(8),
        "dm-integrity provided_data_sectors ({data_sectors}) is too small or unaligned"
    );

    dm.create_and_activate(
        &integrity_name,
        &format!("CWINT-{}", manifest.protection.luks_uuid),
        data_sectors,
        "integrity",
        int_fresh_params.as_str(),
    )
    .context("activate freshly initialized dm-integrity target")?;
    if let Err(err) = dm.create_and_activate(
        &crypt_name,
        &format!("CWCRYPT-{}", manifest.protection.luks_uuid),
        data_sectors,
        "crypt",
        crypt_params.as_str(),
    ) {
        // Best-effort cleanup of integrity target on first-boot crypt failure.
        let _ = dm.remove(&integrity_name);
        return Err(err).context("activate freshly initialized dm-crypt target");
    }

    // Format ext4 inside the authenticated dm-crypt device before recording
    // the committed COCOPV metadata slots (crash-safe: a crash mid-format
    // leaves slots zeroed rather than committing an unformatted volume).
    let fs_uuid = derive_ext4_uuid(&manifest.protection.luks_uuid);
    let format_res = (|| -> Result<()> {
        let mut crypt_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&crypt_dev)
            .context("open freshly created dm-crypt mapper for ext4 format")?;
        format_ext4(
            &mut crypt_file,
            data_sectors * DM_SECTOR_BYTES,
            fs_uuid,
            "cw-conf-ws",
        )
        .context("format confidential ext4 filesystem")?;
        crypt_file
            .sync_all()
            .context("sync formatted confidential ext4")?;
        Ok(())
    })();
    if let Err(err) = format_res {
        // Best-effort teardown of fresh targets if ext4 formatting failed.
        let _ = dm.remove(&crypt_name);
        let _ = dm.remove(&integrity_name);
        return Err(err);
    }

    let record = VolumeMetadataRecord::new(1, manifest, manifest_digest, data_sectors);
    let encoded_slot = record.encode_slot(&keys.record_auth_key);
    write_metadata_slots(&mut dev, &encoded_slot, &encoded_slot)?;

    Ok(UnlockedConfidentialStorage {
        integrity_mapper: integrity_name,
        crypt_mapper: crypt_name,
        crypt_device_path: crypt_dev,
        data_sectors,
        freshly_formatted: true,
    })
}

fn read_metadata_slots(
    dev: &mut File,
) -> Result<([u8; METADATA_SLOT_BYTES], [u8; METADATA_SLOT_BYTES])> {
    let mut raw = [0u8; METADATA_SLOT_BYTES * METADATA_SLOT_COUNT];
    dev.seek(SeekFrom::Start(METADATA_OFFSET_BYTES))
        .context("seek to COCOPV metadata region")?;
    dev.read_exact(&mut raw)
        .context("read COCOPV dual metadata slots")?;
    let mut slot0 = [0u8; METADATA_SLOT_BYTES];
    let mut slot1 = [0u8; METADATA_SLOT_BYTES];
    slot0.copy_from_slice(&raw[..METADATA_SLOT_BYTES]);
    slot1.copy_from_slice(&raw[METADATA_SLOT_BYTES..]);
    Ok((slot0, slot1))
}

fn write_metadata_slots(
    dev: &mut File,
    slot0: &[u8; METADATA_SLOT_BYTES],
    slot1: &[u8; METADATA_SLOT_BYTES],
) -> Result<()> {
    dev.seek(SeekFrom::Start(METADATA_OFFSET_BYTES))
        .context("seek to COCOPV metadata region for write")?;
    dev.write_all(slot0)
        .context("write COCOPV metadata slot 0")?;
    dev.sync_all().context("sync COCOPV metadata slot 0")?;
    dev.write_all(slot1)
        .context("write COCOPV metadata slot 1")?;
    dev.sync_all().context("sync COCOPV metadata slot 1")?;
    Ok(())
}

fn select_valid_metadata(
    slot0: &[u8; METADATA_SLOT_BYTES],
    slot1: &[u8; METADATA_SLOT_BYTES],
    auth_key: &[u8; 32],
) -> Result<Option<VolumeMetadataRecord>> {
    let r0 = VolumeMetadataRecord::decode_slot(slot0, auth_key).ok();
    let r1 = VolumeMetadataRecord::decode_slot(slot1, auth_key).ok();
    match (r0, r1) {
        (Some(a), Some(b)) => Ok(Some(if a.generation >= b.generation { a } else { b })),
        (Some(a), None) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn flush_block_device_buffers(file: &File) -> Result<()> {
    // SAFETY: `file` is an open Linux block device descriptor and `BLKFLSBUF`
    // takes no pointer argument.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF) };
    ensure!(
        rc == 0,
        "BLKFLSBUF failed on confidential block device: {}",
        io::Error::last_os_error()
    );
    Ok(())
}

fn read_dm_integrity_provided_sectors(dev: &mut File) -> Result<u64> {
    // Flush kernel page cache so readahead from `read_metadata_slots` never
    // masks the superblock written directly by `dm-integrity` via bio.
    flush_block_device_buffers(dev)?;
    let mut sb = [0u8; 64];
    dev.seek(SeekFrom::Start(DATA_OFFSET_BYTES))
        .context("seek to dm-integrity superblock")?;
    dev.read_exact(&mut sb)
        .context("read dm-integrity superblock")?;
    ensure!(
        sb[0..8] == DM_INTEGRITY_SB_MAGIC,
        "dm-integrity superblock magic mismatch after initialization"
    );
    let sectors = u64::from_le_bytes(
        sb[DM_INTEGRITY_PROVIDED_SECTORS_OFFSET..DM_INTEGRITY_PROVIDED_SECTORS_OFFSET + 8]
            .try_into()
            .unwrap_or([0u8; 8]),
    );
    Ok(sectors)
}

fn derive_ext4_uuid(luks_uuid: &str) -> [u8; 16] {
    if let Ok(parsed) = uuid::Uuid::parse_str(luks_uuid) {
        return *parsed.as_bytes();
    }
    let digest = Sha256::digest(luks_uuid.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn select_kbs_netns(broker: bool) -> &'static str {
    if broker {
        PLATFORM_NETWORK_NAMESPACE_PATH
    } else {
        NETWORK_NAMESPACE_PATH
    }
}

/// Verifies that the untrusted host's `CWINITDT` payload hashes to the
/// hardware-bound `HOST_DATA` reported by `/dev/sev-guest`.
fn verify_init_data_host_data<F, E>(init_data: &ConfidentialInitData, fetch_report: F) -> Result<()>
where
    F: FnOnce() -> std::result::Result<SnpAttestationReport, E>,
    E: std::fmt::Display,
{
    let report = fetch_report()
        .map_err(|err| anyhow::anyhow!("fetch SEV-SNP report for HOST_DATA check: {err}"))?;
    ensure!(
        report.matches_host_data(&init_data.host_data_bytes()),
        "CWINITDT SHA-256 does not match AMD SEV-SNP hardware HOST_DATA"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sample_init_data() -> ConfidentialInitData {
        let toml = r#"
version = "0.1.0"
algorithm = "sha256"

[data]
codewire_kbs_url = "https://10.44.0.45:8080"
codewire_kbs_ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
codewire_workspace_storage_key_id = "11111111-2222-3333-4444-555555555555"
codewire_workspace_storage_manifest_tag = "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
codewire_workspace_binding_url = "https://binding.measured.example/v1"
codewire_measured_binding_roots = "-----BEGIN CERTIFICATE-----\nMEASURED\n-----END CERTIFICATE-----\n"
codewire_cw_runtime_catalog_sha256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
"#;
        ConfidentialInitData::parse_raw(toml.as_bytes()).unwrap()
    }

    #[test]
    fn confidential_cmdline_matches_exact_token_only() {
        assert!(is_confidential_cmdline(
            "console=ttyS0 rdinit=/init codewire.hosted_broker=1 codewire.confidential=1"
        ));
        assert!(!is_confidential_cmdline(
            "console=ttyS0 rdinit=/init codewire.hosted_broker=1"
        ));
        assert!(!is_confidential_cmdline(
            "console=ttyS0 codewire.confidential=0"
        ));
        assert!(!is_confidential_cmdline(
            "console=ttyS0 notcodewire.confidential=1"
        ));
    }

    #[test]
    fn measured_overrides_pin_binding_and_strip_host_tailnet_and_api_proxy() {
        let init_data = sample_init_data();
        assert_eq!(
            init_data.cw_runtime_catalog_sha256.as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );

        let mut env = BTreeMap::new();
        for name in crate::hosted_control::HOSTED_ENVIRONMENT_NAMES {
            env.insert(name.to_owned(), format!("untrusted-{name}"));
        }
        env.insert(
            WORKSPACE_BINDING_URL_ENV.to_owned(),
            "https://evil-host.example".to_owned(),
        );
        env.insert(
            codewire_daemon_proto::WORKSPACE_MEASURED_BINDING_ROOTS_ENV.to_owned(),
            "ROGUE-PEM".to_owned(),
        );
        env.insert(
            codewire_daemon_proto::WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV.to_owned(),
            "00000000-0000-0000-0000-000000000000".to_owned(),
        );
        env.insert(
            codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV.to_owned(),
            "true".to_owned(),
        );
        env.insert(SANDBOX_API_PROXY_ENV.to_owned(), "1".to_owned());
        env.insert(
            "CODEWIRE_INLINE_BINDING_PUBKEY".to_owned(),
            "rogue-pubkey".to_owned(),
        );
        env.insert("CODEWIRE_PREBOOT_STANDBY".to_owned(), "1".to_owned());
        env.insert("HOME".to_owned(), "/tmp/evil".to_owned());
        env.insert("USER".to_owned(), "root".to_owned());
        env.insert("CODEWIRE_UNTRUSTED_EXTRA".to_owned(), "drop-me".to_owned());

        let mut roots = BTreeMap::new();
        roots.insert("rogue.pem".to_owned(), "ROGUE".to_owned());
        let mut extra = BTreeMap::new();
        extra.insert("extra.pem".to_owned(), "EXTRA".to_owned());

        let mut settings = HostedSettings {
            environment: env,
            binding_tls_roots: roots,
            coordinator_extra_roots: extra,
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        };
        apply_measured_overrides(&mut settings, &init_data);

        assert_eq!(
            settings
                .environment
                .get(WORKSPACE_BINDING_URL_ENV)
                .map(String::as_str),
            Some("https://binding.measured.example/v1")
        );
        assert_eq!(
            settings
                .environment
                .get(codewire_daemon_proto::WORKSPACE_MEASURED_BINDING_ROOTS_ENV)
                .map(String::as_str),
            Some(init_data.measured_binding_roots.as_str())
        );
        assert_eq!(
            settings
                .environment
                .get(codewire_daemon_proto::WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV)
                .map(String::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(MEASURED_BINDING_ROOTS_FILENAME, "ca.crt");

        for allowed in CONFIDENTIAL_ALLOWED_HOSTED_ENVIRONMENT_NAMES {
            assert_eq!(
                settings.environment.get(allowed).map(String::as_str),
                Some(format!("untrusted-{allowed}").as_str()),
                "allowlisted broker hint {allowed} must be retained"
            );
        }
        for forbidden in [
            codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV,
            SANDBOX_API_PROXY_ENV,
            "CODEWIRE_INLINE_BINDING_PUBKEY",
            "CODEWIRE_PREBOOT_STANDBY",
            "CODEWIRE_WORKSPACE_SHIM_ADDR",
            "CODEWIRE_CODEX_LOGIN_CHECK_PERIOD_SECONDS",
            "CODEWIRE_PREWARM_BROWSER",
            "HOME",
            "USER",
            "CODEWIRE_UNTRUSTED_EXTRA",
        ] {
            assert!(
                !settings.environment.contains_key(forbidden),
                "non-allowlisted host env {forbidden} must be stripped"
            );
        }
        assert_eq!(
            settings.environment.len(),
            CONFIDENTIAL_ALLOWED_HOSTED_ENVIRONMENT_NAMES.len() + 3
        );
        assert_eq!(settings.binding_tls_roots.len(), 1);
        assert_eq!(
            settings
                .binding_tls_roots
                .get(MEASURED_BINDING_ROOTS_FILENAME)
                .map(String::as_str),
            Some(init_data.measured_binding_roots.as_str())
        );
        assert!(settings.coordinator_extra_roots.is_empty());
    }

    #[test]
    fn confidential_seed_rejects_untrusted_egress_ca_and_interception_config() {
        let base_seed = || {
            Seed::new(
                uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
                1,
                17_777,
                "0123456789abcdef0123456789abcdef",
            )
            .unwrap()
            .with_hosted()
        };
        let rogue_ca = {
            let ca =
                codewire_egress_front_door::EnvironmentCa::generate(["api.github.com"]).unwrap();
            crate::EgressCaCertificate::from_der(ca.certificate_der().to_vec()).unwrap()
        };

        // 1. Untrusted CWSEED1 carrying an egress CA root fails closed.
        let with_ca = base_seed().with_egress_ca(rogue_ca.clone());
        let err = validate_and_strip_confidential_seed(&with_ca).unwrap_err();
        assert!(
            err.to_string().contains("egress_ca"),
            "unexpected error: {err}"
        );

        // 2. Untrusted CWSEED1 carrying an egress CA + GitHub placeholder fails closed.
        let placeholders = crate::SeedPlaceholders::new([(
            crate::PlaceholderSlot::GitHub,
            codewire_access::CredentialPlaceholder::parse(&format!("cwp1_{}A", "D".repeat(42)))
                .unwrap(),
        )])
        .unwrap();
        let with_ca_and_placeholder = base_seed()
            .with_egress_ca(rogue_ca)
            .with_credential_placeholders(placeholders)
            .unwrap();
        assert!(validate_and_strip_confidential_seed(&with_ca_and_placeholder).is_err());

        // 3. Untrusted CWSEED1 carrying managed_credential_clients fails closed.
        let clients =
            codewire_access::ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let with_clients = base_seed().with_managed_credential_clients(clients);
        let err = validate_and_strip_confidential_seed(&with_clients).unwrap_err();
        assert!(
            err.to_string().contains("managed_credential_clients"),
            "unexpected error: {err}"
        );

        // 4. Clean framing seed strips non-framing fields and emits no trust env.
        let dirty_framing = base_seed()
            .with_docker_data_disk()
            .with_cw_runtime_catalog_sha256(Sha256Value::calculate(b"untrusted-catalog"));
        let stripped = validate_and_strip_confidential_seed(&dirty_framing).unwrap();
        assert_eq!(stripped.vm_id(), dirty_framing.vm_id());
        assert_eq!(stripped.generation(), dirty_framing.generation());
        assert_eq!(
            stripped.daemon_vsock_port(),
            dirty_framing.daemon_vsock_port()
        );
        assert_eq!(stripped.auth_token(), dirty_framing.auth_token());
        assert!(stripped.hosted());
        assert!(stripped.docker_data_disk());
        assert!(stripped.egress_ca().is_none());
        assert_eq!(
            stripped.managed_credential_clients(),
            codewire_access::ManagedCredentialClients::default()
        );
        assert!(stripped.credential_placeholders().entries().is_empty());
        assert!(stripped.cw_runtime_catalog_sha256().is_none());
        assert!(stripped.sandbox_server_url().is_none());
        assert!(super::super::interception::from_seed(&stripped).is_none());
    }

    #[test]
    fn select_valid_metadata_prefers_higher_generation_and_handles_corrupt_slot() {
        let synthetic_sha = "1".repeat(64);
        let manifest_json = format!(
            r#"{{"schemaVersion":3,"volumeId":"env-1","volumeVersion":"v1","deviceSizeBytes":1073741824,"access":"readWrite","protection":{{"type":"luks2-integrity-rw","profileVersion":1,"keyUri":"kbs:///default/k/1","keySha256":"{synthetic_sha}","luksUuid":"11111111-2222-3333-4444-555555555555"}}}}"#
        );
        let manifest_bytes = manifest_json.as_bytes();
        let digest: [u8; 32] = Sha256::digest(manifest_bytes).into();
        let tag = format!(
            "sha256-{}",
            crate::confidential::init_data::encode_lower_hex(&digest)
        );
        let (manifest, manifest_digest) =
            StorageManifest::parse_and_validate(manifest_bytes, &tag, "kbs:///default/k/1")
                .unwrap();
        let auth_key = [0x99u8; 32];
        let rec1 = VolumeMetadataRecord::new(1, &manifest, manifest_digest, 200_000);
        let rec2 = VolumeMetadataRecord::new(2, &manifest, manifest_digest, 200_000);
        let slot_a = rec1.encode_slot(&auth_key);
        let slot_b = rec2.encode_slot(&auth_key);

        let picked = select_valid_metadata(&slot_a, &slot_b, &auth_key)
            .unwrap()
            .unwrap();
        assert_eq!(picked.generation, 2);

        let mut corrupt = slot_b;
        corrupt[40] ^= 0xFF;
        let fallback = select_valid_metadata(&slot_a, &corrupt, &auth_key)
            .unwrap()
            .unwrap();
        assert_eq!(fallback.generation, 1);

        let zeros = [0u8; METADATA_SLOT_BYTES];
        assert!(
            select_valid_metadata(&zeros, &zeros, &auth_key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn read_or_default_confidential_oci_config_uses_disk_or_synthesizes_published_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lower");
        std::fs::create_dir_all(lower.join("etc")).unwrap();
        std::fs::write(
            lower.join("etc/passwd"),
            "codewire:x:1000:1000::/home/codewire:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(lower.join("etc/group"), "codewire:x:1000:\n").unwrap();

        // 1. Missing /image/config.json without entrypoint.sh synthesizes valid defaults.
        let verity_sha = Sha256Value::calculate(b"verity-root");
        let fallback_no_ep =
            read_or_default_confidential_oci_config(dir.path(), &lower, verity_sha).unwrap();
        let plan_no_ep =
            WorkspacePlan::from_confidential_verified_disk(verity_sha, &fallback_no_ep, &lower)
                .unwrap();
        assert_eq!(plan_no_ep.workload_args, vec!["sleep", "infinity"]);
        assert_eq!(plan_no_ep.identity.uid, 1000);

        // 2. Missing /image/config.json with /lower/entrypoint.sh selects ["/entrypoint.sh", "sleep", "infinity"].
        std::fs::write(lower.join("entrypoint.sh"), "#!/bin/sh\nexec \"$@\"\n").unwrap();
        let fallback_with_ep =
            read_or_default_confidential_oci_config(dir.path(), &lower, verity_sha).unwrap();
        let plan_with_ep =
            WorkspacePlan::from_confidential_verified_disk(verity_sha, &fallback_with_ep, &lower)
                .unwrap();
        assert_eq!(
            plan_with_ep.workload_args,
            vec!["/entrypoint.sh", "sleep", "infinity"]
        );

        // 3. Explicit /image/config.json on the dm-verity disk wins verbatim.
        let explicit = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/custom"]}}"#;
        std::fs::write(dir.path().join("config.json"), explicit).unwrap();
        let read_explicit =
            read_or_default_confidential_oci_config(dir.path(), &lower, verity_sha).unwrap();
        assert_eq!(read_explicit, explicit);

        // 4. Symlinked /image/config.json fails closed instead of falling back.
        std::fs::remove_file(dir.path().join("config.json")).unwrap();
        std::os::unix::fs::symlink(lower.join("etc/passwd"), dir.path().join("config.json"))
            .unwrap();
        assert!(read_or_default_confidential_oci_config(dir.path(), &lower, verity_sha).is_err());
    }

    #[test]
    fn select_kbs_netns_keeps_eth0_and_kbs_in_platform_netns_for_broker_mode() {
        assert_eq!(select_kbs_netns(true), PLATFORM_NETWORK_NAMESPACE_PATH);
        assert_eq!(select_kbs_netns(false), NETWORK_NAMESPACE_PATH);
    }

    fn synthetic_report_with_host_data(host_data: [u8; 32]) -> SnpAttestationReport {
        let mut raw = [0u8; crate::confidential::sev_guest::SNP_REPORT_LEN];
        raw[0..4].copy_from_slice(&5u32.to_le_bytes());
        raw[0x0c0..0x0e0].copy_from_slice(&host_data);
        SnpAttestationReport::from_raw_bytes(&raw).unwrap()
    }

    #[test]
    fn verify_init_data_host_data_rejects_forged_cwinitdt_before_runtime_mount() {
        let init_data = sample_init_data();
        let expected = init_data.host_data_bytes();
        verify_init_data_host_data(&init_data, || {
            Ok::<_, &str>(synthetic_report_with_host_data(expected))
        })
        .expect("matching hardware HOST_DATA must succeed");

        let mut forged = expected;
        forged[31] ^= 0x80;
        let err = verify_init_data_host_data(&init_data, || {
            Ok::<_, &str>(synthetic_report_with_host_data(forged))
        })
        .expect_err("forged CWINITDT with mismatched HOST_DATA must fail closed");
        assert!(
            err.to_string().contains("HOST_DATA"),
            "unexpected error: {err:#}"
        );

        let report_err = verify_init_data_host_data(&init_data, || {
            Err::<SnpAttestationReport, _>("sev-guest unavailable")
        })
        .expect_err("missing hardware report must fail closed");
        assert!(
            report_err.to_string().contains("sev-guest unavailable"),
            "unexpected error: {report_err:#}"
        );
    }
}
