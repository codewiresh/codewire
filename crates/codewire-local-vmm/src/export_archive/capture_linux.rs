//! Linux Cloud Hypervisor read-only capture boot driver
//! (`docs/journeys/local-vm-export.md`).

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use codewire_vmm_guest_probe::{
    ExportCaptureOptions, ExportCaptureRequest, GUEST_EXPORT_CAPTURE_VSOCK_PORT,
    MAX_EXPORT_ENTRIES, Seed,
};
use rand::RngCore as _;
use tokio::io::AsyncWriteExt as _;
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    CaptureLocalVmRequest, CaptureScratchDir, ExportArchiveError, ExportArchiveManifest,
    StageArchiveParams, compress_framed_capture_to_file,
};
use crate::artifact::ArtifactLock;
use crate::cloud_hypervisor::ExportCaptureVmConfig;
use crate::hybrid_vsock::connect_hybrid_vsock;
use crate::socket_dir;
use crate::state::publish_seed;

const CAPTURE_BOOT_TIMEOUT: Duration = Duration::from_secs(30);
const CAPTURE_CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);
const CAPTURE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

struct SocketScratchGuard {
    dir: PathBuf,
}

impl Drop for SocketScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Boot a short-lived, read-only, network-less Cloud Hypervisor capture VM
/// against a CoW/reflink clone of `request.source_state_disk`, stream the
/// scrubbed pax tar over vsock, compress to `<exports_dir>/<op_id>.tar.zst`,
/// and write the sibling `<op_id>.json` manifest.
pub async fn capture_local_vm_archive(
    request: &CaptureLocalVmRequest<'_>,
) -> Result<ExportArchiveManifest, ExportArchiveError> {
    let lock = ArtifactLock::read(request.artifact_lock)
        .map_err(|error| ExportArchiveError::Artifact(error.to_string()))?;
    let artifacts = lock
        .admit(request.artifact_root)
        .await
        .map_err(|error| ExportArchiveError::Artifact(error.to_string()))?;

    let scratch = CaptureScratchDir::create(
        request.exports_dir,
        request.operation_id,
        request.source_state_disk,
    )?;

    let sockets_base = socket_dir::prepare(request.state_root)
        .map_err(|error| ExportArchiveError::Runtime(error.to_string()))?;
    let short_id = &request.operation_id.simple().to_string()[..12];
    let socket_root = socket_dir::ensure_subdirectory(&sockets_base, &["exp", short_id])
        .map_err(|error| ExportArchiveError::Runtime(error.to_string()))?;
    let _socket_guard = SocketScratchGuard {
        dir: socket_root.clone(),
    };
    let api_dir = socket_root.join("api");
    let vsock_dir = socket_root.join("vsock");
    fs::DirBuilder::new().mode(0o700).create(&api_dir)?;
    fs::DirBuilder::new().mode(0o700).create(&vsock_dir)?;
    let api_socket = api_dir.join("api.sock");
    let vsock_socket = vsock_dir.join("vsock.sock");

    let capture_vm_id = Uuid::new_v4();
    let auth_token = generate_capture_token();
    let seed = Seed::for_export_capture(
        capture_vm_id,
        GUEST_EXPORT_CAPTURE_VSOCK_PORT,
        auth_token.as_str(),
    )
    .map_err(|error| ExportArchiveError::Runtime(format!("encode capture seed: {error}")))?;
    let seed_disk = scratch.dir().join("seed.raw");
    publish_seed(&seed_disk, &seed.encode())
        .map_err(|error| ExportArchiveError::Runtime(format!("publish capture seed: {error}")))?;

    let command = ExportCaptureVmConfig::new(
        &artifacts,
        seed_disk,
        scratch.state_disk().to_owned(),
        api_socket,
        vsock_socket.clone(),
        capture_cid(capture_vm_id),
    )
    .command()
    .map_err(|error| ExportArchiveError::Runtime(format!("capture VM config: {error}")))?;

    let mut child = crate::swept_tokio_command(command.program(), &[])
        .args(command.arguments())
        .current_dir(scratch.dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| ExportArchiveError::Runtime(format!("spawn capture VM: {error}")))?;

    let stream = wait_for_capture_vsock(&mut child, &vsock_socket).await?;

    let options = ExportCaptureOptions {
        include_home: request.include_home,
        exclude_ssh_private_keys: request.exclude_ssh_private_keys,
        max_uncompressed_bytes: request.max_uncompressed_bytes,
        max_entries: MAX_EXPORT_ENTRIES,
        dry_run: false,
    };
    let signed_request = ExportCaptureRequest::signed(&options, auth_token.as_str());
    let req_bytes = serde_json::to_vec(&signed_request)?;
    let req_len = u32::try_from(req_bytes.len())
        .map_err(|_| ExportArchiveError::Runtime("capture request length overflow".to_owned()))?;

    let mut stream = stream;
    stream.write_all(&req_len.to_be_bytes()).await?;
    stream.write_all(&req_bytes).await?;
    stream.flush().await?;

    let std_stream = stream.into_std()?;
    std_stream.set_nonblocking(false)?;

    let exports_dir = request.exports_dir.to_owned();
    let operation_id = request.operation_id;
    let source_environment_id = request.source_environment_id;
    let source_arch = request.source_arch.to_owned();
    let include_home = request.include_home;
    let max_compressed_bytes = request.max_compressed_bytes;
    let max_uncompressed_bytes = request.max_uncompressed_bytes;

    let manifest_result = tokio::task::spawn_blocking(move || {
        let params = StageArchiveParams {
            exports_dir: &exports_dir,
            operation_id,
            source_environment_id,
            source_arch: &source_arch,
            include_home,
            max_compressed_bytes,
            max_uncompressed_bytes,
        };
        compress_framed_capture_to_file(std_stream, &params)
    })
    .await
    .map_err(|error| ExportArchiveError::Runtime(format!("capture compression task: {error}")))?;

    reap_capture_vm(&mut child).await;
    manifest_result
}

async fn wait_for_capture_vsock(
    child: &mut tokio::process::Child,
    vsock_socket: &Path,
) -> Result<tokio::net::UnixStream, ExportArchiveError> {
    let deadline = Instant::now() + CAPTURE_BOOT_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(ExportArchiveError::Runtime(format!(
                "export capture VM exited before accepting connection ({status})"
            )));
        }
        if vsock_socket.exists()
            && let Ok(stream) =
                connect_hybrid_vsock(vsock_socket, GUEST_EXPORT_CAPTURE_VSOCK_PORT).await
        {
            return Ok(stream);
        }
        if Instant::now() >= deadline {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(ExportArchiveError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for export capture VM vsock listener",
            )));
        }
        tokio::time::sleep(CAPTURE_CONNECT_RETRY_DELAY).await;
    }
}

async fn reap_capture_vm(child: &mut tokio::process::Child) {
    if tokio::time::timeout(CAPTURE_SHUTDOWN_TIMEOUT, child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

fn generate_capture_token() -> Zeroizing<String> {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Zeroizing::new(hex)
}

fn capture_cid(vm_id: Uuid) -> u32 {
    let raw = u32::from_le_bytes(vm_id.as_bytes()[..4].try_into().unwrap_or([3, 0, 0, 0]));
    (raw % (u32::MAX - 10)) + 3
}
