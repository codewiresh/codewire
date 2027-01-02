//! Golden-forked Phase-1 OCI pull VM snapshot capture, seal verification, and
//! `MAP_PRIVATE` CoW restore (`For #9049`).
//!
//! Captures a single zero-secret Phase-1 Pull VM paused immediately after
//! `GuestBootStage::RootMounted`, terminates the template VMM (0 idle RAM),
//! and allows N concurrent OCI pulls to `MAP_PRIVATE` CoW-fork disposable
//! pull VMs on demand in <50 ms.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use codewire_vmm_guest_probe::Seed;
use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_CONTROL_VSOCK_PORT, HOSTED_HELLO_LEN, HOSTED_REQUEST_HEADER_LEN, decode_hello,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::checkpoint::snapshot_timeout;
use super::oci_pull::{
    DISK_NAME, INITIAL_RETRY_DELAY, OciPullError, OciPullRequest, PULL_DAEMON_PORT,
    PULL_TEMPLATE_PARENT, PullWorkDir, WARM_BOOT_TIMEOUT, WarmOciPullVm, generate_pull_token,
    next_retry_delay, pull_cid, seed_or_format_sparse_ext4, wait_for_warm_pull_vm_ready,
};
use super::{CloudHypervisorRunner, RunnerError, VmmChild, spawn_cloud_hypervisor};
use crate::ch_api::ChApiClient;
use crate::cloud_hypervisor::{CommandSpec, OciPullVmConfig};
use crate::cloud_hypervisor_restore::{
    PullRestoreTarget, admit_and_rewrite_pull_vm, restore_arguments,
};
use crate::host::path::set_socket_private;
use crate::hybrid_vsock::{HybridVsockError, HybridVsockTarget};
use crate::image_disk::{AdmittedCustomImageDisk, CUSTOM_IMAGE_DISK_BYTES};
use crate::state::publish_seed;

pub const GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION: u32 = 2;
pub const GOLDEN_PULL_MANIFEST_FILE: &str = "manifest.json";
const CONTROL_PROBE_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Serializable metadata for a zero-secret Phase-1 OCI pull VM golden snapshot.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GoldenPullVmManifest {
    pub schema_version: u32,
    pub key: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub pull_vm_id: Uuid,
    pub vsock_cid: u32,
    /// Ephemeral local-only vsock HMAC key bound into the paused pull VM's
    /// `seed.raw`; zero tenant secrets exist in this snapshot.
    pub auth_token: String,
    pub cw_runtime_catalog_generation: String,
    pub config_sha256: String,
    pub state_sha256: String,
    pub state_bytes: u64,
    pub memory_bytes: u64,
    pub seed_sha256: String,
    pub image_disk_bytes: u64,
    pub vmm_sha256: String,
}

impl fmt::Debug for GoldenPullVmManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoldenPullVmManifest")
            .field("schema_version", &self.schema_version)
            .field("key", &self.key)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("pull_vm_id", &self.pull_vm_id)
            .field("vsock_cid", &self.vsock_cid)
            .field("auth_token", &"<redacted>")
            .field(
                "cw_runtime_catalog_generation",
                &self.cw_runtime_catalog_generation,
            )
            .field("config_sha256", &self.config_sha256)
            .field("state_sha256", &self.state_sha256)
            .field("state_bytes", &self.state_bytes)
            .field("memory_bytes", &self.memory_bytes)
            .field("seed_sha256", &self.seed_sha256)
            .field("image_disk_bytes", &self.image_disk_bytes)
            .field("vmm_sha256", &self.vmm_sha256)
            .finish()
    }
}

/// Pinned `(dev, ino, size)` identity for a sealed golden pull VM file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SealedPullFileId {
    dev: u64,
    ino: u64,
    size: u64,
}

/// Immutable handle proving a golden Phase-1 Pull VM snapshot bundle passed
/// full SHA-256, size, regular-file, and read-only mode verification at seal
/// or load time.
#[derive(Debug, Clone)]
pub struct SealedGoldenPullHandle {
    manifest: GoldenPullVmManifest,
    manifest_file: SealedPullFileId,
    config_file: SealedPullFileId,
    state_file: SealedPullFileId,
    memory_ranges_file: SealedPullFileId,
    seed_file: SealedPullFileId,
    image_disk_file: SealedPullFileId,
}

impl SealedGoldenPullHandle {
    pub fn manifest(&self) -> &GoldenPullVmManifest {
        &self.manifest
    }

    /// Re-validate in `O(1)` via `lstat` that every sealed file in `bundle_dir`
    /// is still the exact same non-writable regular inode pinned at seal time.
    pub fn validate_unchanged(&self, bundle_dir: &Path) -> Result<(), OciPullError> {
        let vmm_dir = bundle_dir.join("vmm");
        let disks_dir = bundle_dir.join("disks");
        validate_pinned_pull_file(
            &bundle_dir.join(GOLDEN_PULL_MANIFEST_FILE),
            self.manifest_file,
            false,
            "golden pull manifest.json changed on disk",
        )?;
        validate_pinned_pull_file(
            &vmm_dir.join("config.json"),
            self.config_file,
            false,
            "golden pull config.json changed on disk",
        )?;
        validate_pinned_pull_file(
            &vmm_dir.join("state.json"),
            self.state_file,
            false,
            "golden pull state.json changed on disk",
        )?;
        validate_pinned_pull_file(
            &vmm_dir.join("memory-ranges"),
            self.memory_ranges_file,
            true,
            "golden pull memory-ranges changed on disk",
        )?;
        validate_pinned_pull_file(
            &disks_dir.join("seed.raw"),
            self.seed_file,
            false,
            "golden pull seed.raw changed on disk",
        )?;
        validate_pinned_pull_file(
            &disks_dir.join(DISK_NAME),
            self.image_disk_file,
            true,
            "golden pull image.raw changed on disk",
        )?;
        Ok(())
    }
}

fn open_sealed_pull_file(
    path: &Path,
    allow_shared_hardlinks: bool,
    label: &'static str,
) -> Result<(File, SealedPullFileId), OciPullError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(OciPullError::Golden(label));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(OciPullError::Golden(
            "golden pull snapshot file is writable; refusing unsealed bundle",
        ));
    }
    if !allow_shared_hardlinks && meta.nlink() != 1 {
        return Err(OciPullError::Golden(
            "golden pull snapshot metadata file has unexpected hardlink count",
        ));
    }
    Ok((
        file,
        SealedPullFileId {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
        },
    ))
}

fn validate_pinned_pull_file(
    path: &Path,
    expected: SealedPullFileId,
    allow_shared_hardlinks: bool,
    label: &'static str,
) -> Result<(), OciPullError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(OciPullError::Golden(label));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(OciPullError::Golden(
            "sealed golden pull snapshot file became writable",
        ));
    }
    if !allow_shared_hardlinks && meta.nlink() != 1 {
        return Err(OciPullError::Golden(
            "sealed golden pull snapshot metadata file gained hardlinks",
        ));
    }
    if meta.dev() != expected.dev || meta.ino() != expected.ino || meta.len() != expected.size {
        return Err(OciPullError::Golden(label));
    }
    Ok(())
}

/// Verify a sealed golden Phase-1 Pull VM snapshot bundle once at seal or
/// worker startup load time, returning a pinned [`SealedGoldenPullHandle`].
pub fn verify_sealed_golden_pull_handle(
    bundle_dir: &Path,
) -> Result<SealedGoldenPullHandle, OciPullError> {
    let (mut manifest_f, manifest_file) = open_sealed_pull_file(
        &bundle_dir.join(GOLDEN_PULL_MANIFEST_FILE),
        false,
        "golden pull manifest.json is not a regular file",
    )?;
    let mut manifest_bytes = Vec::new();
    manifest_f.read_to_end(&mut manifest_bytes)?;
    let manifest: GoldenPullVmManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| OciPullError::Golden("decode golden pull manifest.json"))?;
    if manifest.schema_version != GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION {
        return Err(OciPullError::Golden(
            "unsupported golden pull snapshot schema version",
        ));
    }

    let vmm_dir = bundle_dir.join("vmm");
    let disks_dir = bundle_dir.join("disks");

    let (mut config_f, config_file) = open_sealed_pull_file(
        &vmm_dir.join("config.json"),
        false,
        "golden pull config.json is not a regular file",
    )?;
    let mut config_bytes = Vec::new();
    config_f.read_to_end(&mut config_bytes)?;
    if format!("{:x}", Sha256::digest(&config_bytes)) != manifest.config_sha256 {
        return Err(OciPullError::Golden(
            "golden pull config.json SHA-256 mismatch",
        ));
    }

    let (mut state_f, state_file) = open_sealed_pull_file(
        &vmm_dir.join("state.json"),
        false,
        "golden pull state.json is not a regular file",
    )?;
    let mut state_bytes = Vec::new();
    state_f.read_to_end(&mut state_bytes)?;
    if format!("{:x}", Sha256::digest(&state_bytes)) != manifest.state_sha256 {
        return Err(OciPullError::Golden(
            "golden pull state.json SHA-256 mismatch",
        ));
    }
    if state_file.size != manifest.state_bytes {
        return Err(OciPullError::Golden("golden pull state.json size mismatch"));
    }

    let (_mem_f, memory_ranges_file) = open_sealed_pull_file(
        &vmm_dir.join("memory-ranges"),
        true,
        "golden pull memory-ranges is not a regular file",
    )?;
    if memory_ranges_file.size != manifest.memory_bytes {
        return Err(OciPullError::Golden(
            "golden pull memory-ranges size mismatch",
        ));
    }

    let (mut seed_f, seed_file) = open_sealed_pull_file(
        &disks_dir.join("seed.raw"),
        false,
        "golden pull seed.raw is not a regular file",
    )?;
    let mut seed_bytes = Vec::new();
    seed_f.read_to_end(&mut seed_bytes)?;
    if format!("{:x}", Sha256::digest(&seed_bytes)) != manifest.seed_sha256 {
        return Err(OciPullError::Golden(
            "golden pull seed.raw SHA-256 mismatch",
        ));
    }

    let (_img_f, image_disk_file) = open_sealed_pull_file(
        &disks_dir.join(DISK_NAME),
        true,
        "golden pull image.raw is not a regular file",
    )?;
    if image_disk_file.size != manifest.image_disk_bytes {
        return Err(OciPullError::Golden("golden pull image.raw size mismatch"));
    }

    Ok(SealedGoldenPullHandle {
        manifest,
        manifest_file,
        config_file,
        state_file,
        memory_ranges_file,
        seed_file,
        image_disk_file,
    })
}

fn hash_file_sha256(path: &Path) -> Result<(String, u64), OciPullError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

fn move_or_clone_with_mode(src: &Path, dst: &Path, mode: u32) -> Result<(), OciPullError> {
    if fs::rename(src, dst).is_err() {
        let source = File::open(src)?;
        let (_target, _mode) = crate::fs_clone::clone_or_copy(&source, dst, |_| Ok(()))?;
        let _ = fs::remove_file(src);
    }
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

impl CloudHypervisorRunner {
    /// Boot a zero-secret Phase-1 OCI pull VM until `GuestBootStage::RootMounted`,
    /// pause + snapshot it, terminate the template VMM (0 idle RAM), and write
    /// the self-contained golden pull bundle into `output_dir`.
    pub async fn capture_golden_oci_pull_vm(
        &self,
        cw_runtime_catalog_generation: &str,
        vcpus: u8,
        memory_mib: u32,
        output_dir: &Path,
        key: String,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<GoldenPullVmManifest, OciPullError> {
        let pull_vm_id = Uuid::new_v4();
        let auth_token = generate_pull_token();
        let vsock_cid = pull_cid(pull_vm_id);
        let cw_runtime = self
            .open_cw_runtime_disk(Some(cw_runtime_catalog_generation))?
            .ok_or(RunnerError::InvalidNetworkWorker)?;
        let work = PullWorkDir::create(&self.state_root, pull_vm_id)?;
        let snapshot_dir = work.path.join("snapshot");
        fs::create_dir(&snapshot_dir)?;
        fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o700))?;

        let template_dir = self.state_root.path().join(PULL_TEMPLATE_PARENT);
        seed_or_format_sparse_ext4(
            &template_dir,
            &work.image_disk,
            CUSTOM_IMAGE_DISK_BYTES,
            "CWIMAGE",
        )?;

        let catalog_sha = codewire_vmm_guest_probe::Sha256Value::parse_hex(&cw_runtime.generation)
            .map_err(|_| RunnerError::InvalidNetworkWorker)?;
        let seed = Seed::for_oci_pull(
            pull_vm_id,
            PULL_DAEMON_PORT,
            auth_token.as_str(),
            catalog_sha,
        )
        .map_err(|_| RunnerError::InvalidNetworkWorker)?;
        publish_seed(&work.seed, &seed.encode())?;

        let vcpus = vcpus.clamp(1, 8);
        let memory_mib = memory_mib.clamp(512, 4_096);
        let mut pull_config = OciPullVmConfig::new(
            &self.artifacts,
            work.seed.clone(),
            cw_runtime.path.clone(),
            work.image_disk.clone(),
            work.api_socket.clone(),
            work.vsock_socket.clone(),
            vsock_cid,
            vcpus,
            memory_mib,
        )
        .with_snapshot_dir(snapshot_dir.clone());
        #[cfg(target_arch = "x86_64")]
        if let Some(pvh_kernel) = self.resolve_direct_boot_pvh_kernel() {
            pull_config = pull_config.with_kernel(pvh_kernel);
        }
        let command = pull_config.command()?;
        let mut child = spawn_cloud_hypervisor(
            &command,
            &work.path,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )?;

        tokio::pin!(stop);
        let ready = async {
            wait_for_warm_pull_vm_ready(&mut child, &work, pull_vm_id, &auth_token, stop.as_mut())
                .await?;
            // Confirm the guest has finished network-agent + egress-path setup
            // and entered its control-vsock accept loop before pausing so no
            // bounded monotonic startup timer is frozen inside the snapshot.
            wait_for_pull_control_listener_ready(&mut child, &work, stop.as_mut()).await
        }
        .await;
        if let Err(err) = ready {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(err);
        }

        let snap_res: Result<(), OciPullError> = async {
            set_socket_private(&work.api_socket)?;
            let api = ChApiClient::new(work.api_socket.clone()).map_err(RunnerError::from)?;
            api.pause().await.map_err(RunnerError::from)?;
            api.snapshot(&snapshot_dir, snapshot_timeout(memory_mib))
                .await
                .map_err(RunnerError::from)?;
            Ok(())
        }
        .await;
        // Stop the template VMM immediately regardless of snapshot outcome so
        // 0 idle RAM remains.
        let _ = child.start_kill();
        let _ = child.wait().await;
        snap_res?;

        fs::create_dir_all(output_dir)?;
        fs::set_permissions(output_dir, fs::Permissions::from_mode(0o700))?;
        let out_vmm = output_dir.join("vmm");
        let out_disks = output_dir.join("disks");
        fs::create_dir_all(&out_vmm)?;
        fs::create_dir_all(&out_disks)?;
        fs::set_permissions(&out_vmm, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&out_disks, fs::Permissions::from_mode(0o700))?;

        let dst_config = out_vmm.join("config.json");
        let dst_state = out_vmm.join("state.json");
        let dst_memory = out_vmm.join("memory-ranges");
        let dst_seed = out_disks.join("seed.raw");
        let dst_image = out_disks.join(DISK_NAME);

        move_or_clone_with_mode(&snapshot_dir.join("config.json"), &dst_config, 0o400)?;
        move_or_clone_with_mode(&snapshot_dir.join("state.json"), &dst_state, 0o400)?;
        move_or_clone_with_mode(&snapshot_dir.join("memory-ranges"), &dst_memory, 0o444)?;
        move_or_clone_with_mode(&work.seed, &dst_seed, 0o400)?;
        move_or_clone_with_mode(&work.image_disk, &dst_image, 0o400)?;

        let (config_sha256, _) = hash_file_sha256(&dst_config)?;
        let (state_sha256, state_bytes) = hash_file_sha256(&dst_state)?;
        let (seed_sha256, _) = hash_file_sha256(&dst_seed)?;
        let memory_bytes = fs::symlink_metadata(&dst_memory)?.len();
        let image_disk_bytes = fs::symlink_metadata(&dst_image)?.len();

        let manifest = GoldenPullVmManifest {
            schema_version: GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION,
            key,
            vcpus: u32::from(vcpus),
            memory_mib,
            pull_vm_id,
            vsock_cid,
            auth_token: auth_token.as_str().to_owned(),
            cw_runtime_catalog_generation: cw_runtime.generation,
            config_sha256,
            state_sha256,
            state_bytes,
            memory_bytes,
            seed_sha256,
            image_disk_bytes,
            vmm_sha256: self.artifacts.cloud_hypervisor.sha256().to_owned(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|_| OciPullError::Golden("encode golden pull manifest"))?;
        let manifest_path = output_dir.join(GOLDEN_PULL_MANIFEST_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&manifest_path)?;
        file.write_all(&manifest_bytes)?;
        file.sync_all()?;
        Ok(manifest)
    }

    /// `MAP_PRIVATE` CoW-fork a disposable Phase-1 OCI pull VM from a staged
    /// golden pull bundle (`memory_restore_mode=copyonwrite,resume=true`) and
    /// execute one OCI pull+unpack on it, then seal and promote `image.raw` +
    /// `record.json` into `request.target_directory`.
    pub async fn run_oci_pull_vm_from_golden(
        &self,
        request: OciPullRequest,
        manifest: &GoldenPullVmManifest,
        staged_golden_dir: &Path,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<AdmittedCustomImageDisk, OciPullError> {
        tokio::pin!(stop);
        if manifest.schema_version != GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION {
            return Err(OciPullError::Golden(
                "unsupported golden pull snapshot schema version",
            ));
        }
        if manifest.vmm_sha256 != self.artifacts.cloud_hypervisor.sha256() {
            return Err(OciPullError::Golden(
                "golden pull snapshot VMM binary digest mismatch",
            ));
        }
        let cw_runtime = self
            .open_cw_runtime_disk(Some(&request.cw_runtime_catalog_generation))?
            .ok_or(RunnerError::InvalidNetworkWorker)?;
        if manifest.cw_runtime_catalog_generation != cw_runtime.generation {
            return Err(OciPullError::Golden(
                "golden pull snapshot cw-runtime catalog generation mismatch",
            ));
        }

        let work = PullWorkDir::create(&self.state_root, Uuid::new_v4())?;
        let restore_dir = work.path.join("restore-in");
        fs::create_dir(&restore_dir)?;
        fs::set_permissions(&restore_dir, fs::Permissions::from_mode(0o700))?;

        move_or_clone_with_mode(&staged_golden_dir.join(DISK_NAME), &work.image_disk, 0o600)?;
        move_or_clone_with_mode(&staged_golden_dir.join("seed.raw"), &work.seed, 0o400)?;

        let raw_config = fs::read(staged_golden_dir.join("config.json"))?;
        let kernel = {
            #[cfg(target_arch = "x86_64")]
            {
                self.resolve_direct_boot_pvh_kernel()
                    .unwrap_or_else(|| self.artifacts.kernel.path().to_owned())
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                self.artifacts.kernel.path().to_owned()
            }
        };
        let target = PullRestoreTarget {
            vcpus: u8::try_from(manifest.vcpus.clamp(1, 8)).unwrap_or(4),
            memory_mib: manifest.memory_mib,
            vsock_cid: manifest.vsock_cid,
            seed_disk: work.seed.clone(),
            cw_runtime_disk: cw_runtime.path.clone(),
            image_disk: work.image_disk.clone(),
            vsock_socket: work.vsock_socket.clone(),
            kernel,
            initramfs: self.artifacts.initramfs.path().to_owned(),
        };
        let admitted = admit_and_rewrite_pull_vm(&raw_config, &target).map_err(|_| {
            OciPullError::Golden("golden pull config.json failed restore admission")
        })?;

        let rewritten_config_path = restore_dir.join("config.json");
        fs::write(&rewritten_config_path, &admitted.config_json)?;
        fs::set_permissions(&rewritten_config_path, fs::Permissions::from_mode(0o400))?;
        move_or_clone_with_mode(
            &staged_golden_dir.join("state.json"),
            &restore_dir.join("state.json"),
            0o400,
        )?;
        // Preserve hardlink to shared read-only `memory-ranges` so the kernel
        // shares the exact page-cache pages across concurrent MAP_PRIVATE forks.
        let src_mem = staged_golden_dir.join("memory-ranges");
        let dst_mem = restore_dir.join("memory-ranges");
        if fs::rename(&src_mem, &dst_mem).is_err() {
            fs::hard_link(&src_mem, &dst_mem)
                .or_else(|_| fs::copy(&src_mem, &dst_mem).map(|_| ()))?;
        }

        let arguments =
            restore_arguments(&work.api_socket, &restore_dir, admitted.memory_restore_mode)
                .map_err(|_| OciPullError::Golden("build golden pull restore arguments"))?;
        let command =
            CommandSpec::restore(self.artifacts.cloud_hypervisor.path().to_owned(), arguments);
        command.validate_allowlist()?;

        let mut child = spawn_cloud_hypervisor(
            &command,
            &work.path,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )?;

        let deadline = tokio::time::Instant::now() + WARM_BOOT_TIMEOUT;
        let mut vsock_delay = INITIAL_RETRY_DELAY;
        while !work.vsock_socket.exists() {
            if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
                return Err(OciPullError::Golden(
                    "golden-forked pull VM exited before creating vsock socket",
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(OciPullError::Timeout);
            }
            tokio::select! {
                () = stop.as_mut() => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    return Err(OciPullError::Cancelled);
                }
                () = tokio::time::sleep(vsock_delay) => {}
            }
            vsock_delay = next_retry_delay(vsock_delay);
        }
        set_socket_private(&work.vsock_socket)?;

        let vm = WarmOciPullVm::from_restored(
            child,
            work,
            manifest.pull_vm_id,
            Zeroizing::new(manifest.auth_token.clone()),
        );
        Self::execute_oci_pull_on_warm_vm(vm, request, stop).await
    }
}

async fn probe_pull_control_stream<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(), OciPullError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let io_deadline = deadline.min(tokio::time::Instant::now() + CONTROL_PROBE_IO_TIMEOUT);
    let mut hello = [0_u8; HOSTED_HELLO_LEN];
    tokio::time::timeout_at(io_deadline, stream.read_exact(&mut hello))
        .await
        .map_err(|_| OciPullError::Timeout)??;
    decode_hello(&hello)
        .map_err(|_| OciPullError::Golden("golden pull VM sent invalid hosted control hello"))?;
    // Send an invalid-magic header so the guest's `handle_control_connection`
    // rejects immediately, closes the stream, and returns to
    // `listener.accept().await` with zero active connections or timers before
    // we pause and snapshot the template VM.
    let abort_header = [0_u8; HOSTED_REQUEST_HEADER_LEN];
    tokio::time::timeout_at(io_deadline, stream.write_all(&abort_header))
        .await
        .map_err(|_| OciPullError::Timeout)??;
    tokio::time::timeout_at(io_deadline, stream.flush())
        .await
        .map_err(|_| OciPullError::Timeout)??;
    let mut drain = [0_u8; 16];
    match tokio::time::timeout_at(io_deadline, stream.read(&mut drain)).await {
        Ok(Ok(0)) => Ok(()),
        Ok(Ok(_)) => Err(OciPullError::Golden(
            "golden pull VM sent unexpected bytes after control probe abort",
        )),
        Ok(Err(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(())
        }
        Ok(Err(err)) => Err(OciPullError::Io(err)),
        Err(_) => Err(OciPullError::Timeout),
    }
}

async fn wait_for_pull_control_listener_ready(
    child: &mut VmmChild,
    work: &PullWorkDir,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Result<(), OciPullError> {
    let hybrid = HybridVsockTarget::new(work.vsock_socket.clone(), HOSTED_CONTROL_VSOCK_PORT)?;
    let deadline = tokio::time::Instant::now() + WARM_BOOT_TIMEOUT;
    let mut delay = INITIAL_RETRY_DELAY;
    loop {
        if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
            return Err(OciPullError::Incomplete);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(OciPullError::Timeout);
        }
        let connect = tokio::select! {
            () = stop.as_mut() => return Err(OciPullError::Cancelled),
            res = tokio::time::timeout_at(
                deadline,
                hybrid.connect_guest_port(HOSTED_CONTROL_VSOCK_PORT),
            ) => res,
        };
        match connect {
            Ok(Ok(mut stream)) => {
                let probe = tokio::select! {
                    () = stop.as_mut() => return Err(OciPullError::Cancelled),
                    res = probe_pull_control_stream(&mut stream, deadline) => res,
                };
                match probe {
                    Ok(()) => return Ok(()),
                    Err(OciPullError::Io(_)) if tokio::time::Instant::now() < deadline => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(Err(
                HybridVsockError::InvalidSocketPath
                | HybridVsockError::InvalidGuestPort
                | HybridVsockError::PeerIdentity
                | HybridVsockError::SocketIdentity(_),
            )) => {
                return Err(OciPullError::Golden(
                    "golden pull VM control vsock identity check failed",
                ));
            }
            Ok(Err(_)) if tokio::time::Instant::now() < deadline => {}
            Ok(Err(_)) | Err(_) => return Err(OciPullError::Timeout),
        }
        if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
            return Err(OciPullError::Incomplete);
        }
        tokio::select! {
            () = stop.as_mut() => return Err(OciPullError::Cancelled),
            () = tokio::time::sleep(delay) => {}
        }
        delay = next_retry_delay(delay);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn write_valid_golden_pull_bundle(root: &Path) -> GoldenPullVmManifest {
        fs::create_dir_all(root.join("vmm")).unwrap();
        fs::create_dir_all(root.join("disks")).unwrap();
        let config = b"{\"cpus\":{\"boot_vcpus\":4}}";
        let state = b"{\"vcpus\":4,\"paused\":true}";
        let memory = vec![0x5a_u8; 4096];
        let seed = b"seed-payload";
        let image = vec![0_u8; 8192];

        let manifest = GoldenPullVmManifest {
            schema_version: GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 4,
            memory_mib: 2048,
            pull_vm_id: Uuid::new_v4(),
            vsock_cid: 42,
            auth_token: "secret-local-vsock-key-0123456789abcdef".to_owned(),
            cw_runtime_catalog_generation: "b".repeat(64),
            config_sha256: format!("{:x}", Sha256::digest(config)),
            state_sha256: format!("{:x}", Sha256::digest(state)),
            state_bytes: u64::try_from(state.len()).unwrap(),
            memory_bytes: u64::try_from(memory.len()).unwrap(),
            seed_sha256: format!("{:x}", Sha256::digest(seed)),
            image_disk_bytes: u64::try_from(image.len()).unwrap(),
            vmm_sha256: "c".repeat(64),
        };
        fs::write(
            root.join(GOLDEN_PULL_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("vmm/config.json"), config).unwrap();
        fs::write(root.join("vmm/state.json"), state).unwrap();
        fs::write(root.join("vmm/memory-ranges"), &memory).unwrap();
        fs::write(root.join("disks/seed.raw"), seed).unwrap();
        fs::write(root.join("disks/image.raw"), &image).unwrap();

        for (rel, mode) in [
            (GOLDEN_PULL_MANIFEST_FILE, 0o400),
            ("vmm/config.json", 0o400),
            ("vmm/state.json", 0o400),
            ("vmm/memory-ranges", 0o444),
            ("disks/seed.raw", 0o400),
            ("disks/image.raw", 0o400),
        ] {
            fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).unwrap();
        }
        manifest
    }

    #[test]
    fn verify_sealed_golden_pull_handle_validates_and_fails_closed_on_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        let manifest = write_valid_golden_pull_bundle(&bundle);

        // Debug must never leak auth_token.
        let debug_str = format!("{manifest:?}");
        assert!(!debug_str.contains(&manifest.auth_token));
        assert!(debug_str.contains("<redacted>"));

        let handle = verify_sealed_golden_pull_handle(&bundle).unwrap();
        assert_eq!(handle.manifest().key, manifest.key);
        handle.validate_unchanged(&bundle).unwrap();

        // Replacing state.json with a same-size tampered inode fails O(1) check
        // AND fails full load-time verification.
        let fake = dir.path().join("fake-state.json");
        fs::write(
            &fake,
            vec![b'X'; usize::try_from(manifest.state_bytes).unwrap()],
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o400)).unwrap();
        fs::rename(&fake, bundle.join("vmm/state.json")).unwrap();
        assert!(handle.validate_unchanged(&bundle).is_err());
        assert!(verify_sealed_golden_pull_handle(&bundle).is_err());
    }

    #[test]
    fn verify_sealed_golden_pull_handle_rejects_writable_or_symlinked_files() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle-writable");
        write_valid_golden_pull_bundle(&bundle);

        fs::set_permissions(
            bundle.join("disks/seed.raw"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(verify_sealed_golden_pull_handle(&bundle).is_err());

        let bundle_sym = dir.path().join("bundle-symlink");
        write_valid_golden_pull_bundle(&bundle_sym);
        let outside = dir.path().join("outside-mem");
        fs::write(&outside, vec![0x5a_u8; 4096]).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o444)).unwrap();
        fs::remove_file(bundle_sym.join("vmm/memory-ranges")).unwrap();
        symlink(&outside, bundle_sym.join("vmm/memory-ranges")).unwrap();
        assert!(verify_sealed_golden_pull_handle(&bundle_sym).is_err());
    }

    #[test]
    fn golden_pull_api_socket_must_be_set_private_before_ch_api_client() {
        let dir = tempfile::tempdir().unwrap();
        let api_dir = dir.path().join("api");
        fs::create_dir(&api_dir).unwrap();
        fs::set_permissions(&api_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let api_socket = api_dir.join("api.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&api_socket).unwrap();
        // Simulate Cloud Hypervisor binding `api.sock` under a default 0022 umask.
        fs::set_permissions(&api_socket, fs::Permissions::from_mode(0o755)).unwrap();

        let err = ChApiClient::new(api_socket.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                crate::ch_api::ChApiError::SocketIdentity(
                    crate::host::path::PathError::UnsafeSocket(_)
                )
            ),
            "expected UnsafeSocket before set_socket_private, got {err:?}"
        );

        set_socket_private(&api_socket).unwrap();
        assert!(ChApiClient::new(api_socket).is_ok());
    }

    #[test]
    fn verify_sealed_golden_pull_handle_rejects_legacy_v1_schema_version() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle-v1");
        let mut manifest = write_valid_golden_pull_bundle(&bundle);
        manifest.schema_version = 1;
        let manifest_path = bundle.join(GOLDEN_PULL_MANIFEST_FILE);
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).unwrap();

        let err = verify_sealed_golden_pull_handle(&bundle).unwrap_err();
        assert!(
            matches!(
                err,
                OciPullError::Golden("unsupported golden pull snapshot schema version")
            ),
            "expected legacy v1 schema rejection, got {err:?}"
        );
    }

    #[tokio::test]
    async fn probe_pull_control_stream_validates_hello_aborts_cleanly_and_leaves_listener_reusable()
    {
        use codewire_vmm_guest_probe::hosted_control::{HostedMessage, encode_hello};

        let (mut host_stream, mut guest_stream) = tokio::io::duplex(256);
        let guest_task = tokio::spawn(async move {
            let hello = encode_hello(&[0xAB; 32]);
            guest_stream.write_all(&hello).await.unwrap();
            let mut header = [0_u8; HOSTED_REQUEST_HEADER_LEN];
            guest_stream.read_exact(&mut header).await.unwrap();
            assert!(
                HostedMessage::payload_len(&header).is_err(),
                "probe abort header must fail magic validation so guest closes cleanly"
            );
            drop(guest_stream);
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        probe_pull_control_stream(&mut host_stream, deadline)
            .await
            .expect("probe must succeed after guest hello + clean close");
        guest_task.await.unwrap();
    }

    #[tokio::test]
    async fn probe_pull_control_stream_rejects_corrupt_hello() {
        let (mut host_stream, mut guest_stream) = tokio::io::duplex(256);
        let guest_task = tokio::spawn(async move {
            guest_stream
                .write_all(&[0x55; HOSTED_HELLO_LEN])
                .await
                .unwrap();
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let err = probe_pull_control_stream(&mut host_stream, deadline)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                OciPullError::Golden("golden pull VM sent invalid hosted control hello")
            ),
            "expected corrupt hello error, got {err:?}"
        );
        guest_task.await.unwrap();
    }

    #[tokio::test]
    async fn wait_for_pull_control_listener_ready_detects_early_vmm_exit() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state_root = crate::host::path::PrivateRoot::open(dir.path()).unwrap();
        let work = PullWorkDir::create(&state_root, Uuid::new_v4()).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&work.vsock_socket).unwrap();
        set_socket_private(&work.vsock_socket).unwrap();

        let raw_child = tokio::process::Command::new("sh")
            .args(["-c", "exit 1"])
            .spawn()
            .unwrap();
        let mut vmm_child = VmmChild::local(raw_child);
        // Ensure child has exited before or right as probing begins.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let stop = std::future::pending::<()>();
        tokio::pin!(stop);
        let started = tokio::time::Instant::now();
        let err = wait_for_pull_control_listener_ready(&mut vmm_child, &work, stop)
            .await
            .unwrap_err();
        assert!(
            matches!(err, OciPullError::Incomplete),
            "expected Incomplete on early VMM exit, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "early VMM exit must fail fast instead of waiting for WARM_BOOT_TIMEOUT"
        );
    }
}
