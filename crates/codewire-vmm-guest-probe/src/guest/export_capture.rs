//! Read-only, network-less local VM export capture boot
//! (`docs/journeys/local-vm-export.md`).
//!
//! Attached disks:
//! - `CWSEED1` (ro): `Seed::for_export_capture` carrying a fresh single-use
//!   auth token and no workload/credential/network flags.
//! - `CWSTATE1` (ro): CoW/reflink clone of the stopped VM's `state.raw`,
//!   mounted read-only (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`) at
//!   `/state`.
//!
//! No network interface, credential broker, root disk, Docker disk, or workload
//! container starts in this boot. It serves one authenticated
//! `ExportCaptureRequest` over vsock (`GUEST_EXPORT_CAPTURE_VSOCK_PORT`) and
//! powers off cleanly.

use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use tokio::io::AsyncReadExt as _;
use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};

use super::{
    DEV_PATH, DISK_DISCOVERY_TIMEOUT, PERSISTENT_HOME_PATH, PERSISTENT_WORKSPACE_PATH,
    STATE_MOUNT_PATH, SYS_BLOCK_PATH, create_dir, mount_fs, power_off, validate_block_device,
    wait_for_disk_by_serial,
};
use crate::export_capture::{
    ExportCaptureRequest, FRAME_TAG_ERROR, FRAME_TAG_SUMMARY, FRAME_TAG_TAR_CHUNK,
    GUEST_EXPORT_CAPTURE_ABI_MARKER, GUEST_EXPORT_CAPTURE_VSOCK_PORT, MAX_EXPORT_FRAME_BYTES,
    MAX_EXPORT_REQUEST_BYTES, build_scrubbed_tar, scan_export_inventory,
};
use crate::{STATE_DISK_SERIAL, Seed};

const REQUEST_ACCEPT_TIMEOUT: Duration = Duration::from_secs(60);
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Run the read-only export capture boot, serve one authenticated host request
/// over vsock, and power off cleanly.
pub(super) fn run(seed: &Seed, seed_device: &Path) -> Result<()> {
    // Keep the ABI marker referenced in the compiled guest init binary.
    std::hint::black_box(GUEST_EXPORT_CAPTURE_ABI_MARKER);

    let state_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        STATE_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    ensure!(
        state_device != seed_device,
        "an export capture boot's seed and state disks must be distinct"
    );
    validate_block_device(&state_device)?;
    create_dir(Path::new(STATE_MOUNT_PATH), 0o700)?;
    let state_device_str = state_device
        .to_str()
        .context("state disk path is not valid UTF-8")?;
    mount_fs(
        state_device_str,
        STATE_MOUNT_PATH,
        "ext4",
        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "noload",
    )
    .context("mount state disk read-only for export capture")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("create export capture tokio runtime")?;
    let outcome = runtime.block_on(serve_one_capture(seed.auth_token()));

    // Always power off cleanly whether capture succeeded or failed.
    let _ = power_off();
    outcome
}

async fn serve_one_capture(auth_token: &str) -> Result<()> {
    let listener = VsockListener::bind(VsockAddr::new(
        VMADDR_CID_ANY,
        GUEST_EXPORT_CAPTURE_VSOCK_PORT,
    ))
    .context("bind export capture vsock listener")?;

    let (mut stream, _) = tokio::time::timeout(REQUEST_ACCEPT_TIMEOUT, listener.accept())
        .await
        .context("timed out waiting for host export capture connection")?
        .context("accept export capture vsock connection")?;

    let mut len_buf = [0_u8; 4];
    tokio::time::timeout(REQUEST_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .context("timed out reading export capture request length")?
        .context("read export capture request length")?;
    let req_len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        req_len > 0 && req_len <= MAX_EXPORT_REQUEST_BYTES,
        "invalid export capture request length {req_len}"
    );
    let mut req_buf = vec![0_u8; req_len];
    tokio::time::timeout(REQUEST_IO_TIMEOUT, stream.read_exact(&mut req_buf))
        .await
        .context("timed out reading export capture request")?
        .context("read export capture request")?;

    let request: ExportCaptureRequest =
        serde_json::from_slice(&req_buf).context("decode export capture request JSON")?;
    let options = match request.verify(auth_token) {
        Ok(options) => options,
        Err(error) => {
            let _ =
                send_async_frame(&mut stream, FRAME_TAG_ERROR, error.to_string().as_bytes()).await;
            return Err(error.into());
        }
    };

    let workspace = Path::new(PERSISTENT_WORKSPACE_PATH);
    let home = Path::new(PERSISTENT_HOME_PATH);
    let result = if options.dry_run {
        scan_export_inventory(workspace, Some(home), &options)
    } else {
        let mut framed = AsyncVsockFrameWriter {
            stream: &mut stream,
            handle: tokio::runtime::Handle::current(),
            pending: Vec::with_capacity(MAX_EXPORT_FRAME_BYTES),
        };
        let summary = build_scrubbed_tar(workspace, Some(home), &options, &mut framed);
        if summary.is_ok() {
            framed.flush()?;
        }
        summary
    };

    match result {
        Ok(summary) => {
            let json = serde_json::to_vec(&summary).context("encode export capture summary")?;
            send_async_frame(&mut stream, FRAME_TAG_SUMMARY, &json).await?;
            tokio::io::AsyncWriteExt::flush(&mut stream)
                .await
                .context("flush export capture stream")?;
            Ok(())
        }
        Err(error) => {
            let _ =
                send_async_frame(&mut stream, FRAME_TAG_ERROR, error.to_string().as_bytes()).await;
            let _ = tokio::io::AsyncWriteExt::flush(&mut stream).await;
            Err(error.into())
        }
    }
}

async fn send_async_frame(stream: &mut VsockStream, tag: u8, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len()).context("frame length overflow")?;
    let mut header = [0_u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    tokio::time::timeout(
        REQUEST_IO_TIMEOUT,
        tokio::io::AsyncWriteExt::write_all(stream, &header),
    )
    .await
    .context("timed out writing capture frame header")?
    .context("write capture frame header")?;
    if !payload.is_empty() {
        tokio::time::timeout(
            REQUEST_IO_TIMEOUT,
            tokio::io::AsyncWriteExt::write_all(stream, payload),
        )
        .await
        .context("timed out writing capture frame payload")?
        .context("write capture frame payload")?;
    }
    Ok(())
}

struct AsyncVsockFrameWriter<'a> {
    stream: &'a mut VsockStream,
    handle: tokio::runtime::Handle,
    pending: Vec<u8>,
}

impl AsyncVsockFrameWriter<'_> {
    fn flush_pending(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::take(&mut self.pending);
        self.handle
            .block_on(send_async_frame(self.stream, FRAME_TAG_TAR_CHUNK, &chunk))
            .map_err(io::Error::other)
    }
}

impl Write for AsyncVsockFrameWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut remaining = buf;
        while !remaining.is_empty() {
            let space = MAX_EXPORT_FRAME_BYTES - self.pending.len();
            let take = remaining.len().min(space);
            self.pending.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.pending.len() == MAX_EXPORT_FRAME_BYTES {
                self.flush_pending()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending()
    }
}
