//! Phase 1 isolated arbitrary-OCI pull+unpack guest for a `standard` Pod
//! (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Attached disks (all distinct):
//! - `CWSEED1` (ro): `Seed::for_oci_pull`, carrying only the sealed `cw-runtime`
//!   catalog SHA-256 and fresh single-use auth token.
//! - `CWRUNTIM1` (ro): sealed `cw-runtime` ext4 catalog containing static `cw`.
//! - `CWIMAGE1` (rw): 20 GiB sparse staging ext4 disk for unpacked layers,
//!   `/meta.json`, `/config.json`, and the completion marker.
//!
//! No state disk, root disk, scratch disk, Docker disk, binding token, or
//! credential token enters this VM. It pulls exclusively over `cwegress0` ->
//! `cw-egress` with `StreamPurpose::ImagePull`, streaming layers directly in
//! memory onto `CWIMAGE1`, reports `root-layers-ready`, and powers off.

use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};

use super::{
    CONTROL_PATH, CW_RUNTIME_DISK_SERIAL, CW_RUNTIME_SOURCE, DEV_PATH, DISK_DISCOVERY_TIMEOUT,
    NETWORK_GATEWAY_ADDRESS, NETWORK_NAMESPACE_PATH, STATE_MOUNT_PATH, SYS_BLOCK_PATH, create_dir,
    hosted, image_build, mount_cw_runtime_catalog, mount_fs, power_off, record_boot_stage,
    spawn_guest_network_agent, start_boot_progress, validate_block_device, wait_for_disk_by_serial,
    write_durable,
};
use crate::hosted_control::{
    HOSTED_CONTROL_VSOCK_PORT, HOSTED_HELLO_LEN, HOSTED_REQUEST_HEADER_LEN, HostedControlKey,
    HostedMessage, HostedOciPull, encode_hello, encode_reply,
};
use crate::image_disk::{IMAGE_DISK_MOUNT, IMAGE_DISK_SERIAL};
use crate::setup_apply::COMPLETION_FILE;
use crate::{GuestBootStage, Seed};

const OCI_PULL_PARENT_DIR: &str = "/run/codewire";
const OCI_PULL_RUNTIME_DIR: &str = "/run/codewire/oci-pull";
const OCI_PULL_TOKEN_PATH: &str = "/run/codewire/oci-pull/egress-token";
const OCI_PULL_EROFS_KEY_PATH: &str = "/run/codewire/oci-pull/erofs-upload-key";
const OCI_PULL_EROFS_CACHED_PATH: &str = "/run/codewire/oci-pull/cached-erofs-layers";
const OCI_PULL_GUEST_DIRS: [&str; 4] = [
    CONTROL_PATH,
    OCI_PULL_PARENT_DIR,
    OCI_PULL_RUNTIME_DIR,
    IMAGE_DISK_MOUNT,
];
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the isolated Phase 1 arbitrary-OCI pull+unpack boot, then power off.
/// Returns `Err` on any failure without reporting `root-layers-ready`, so the
/// host promotes nothing and tears down staging files cleanly.
pub(super) fn run(seed: &Seed, seed_device: &Path) -> Result<()> {
    let catalog_sha = seed
        .cw_runtime_catalog_sha256()
        .context("an OCI pull boot must bind its sealed cw-runtime catalog")?;
    let cw_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        CW_RUNTIME_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    let staging_device = wait_for_disk_by_serial(
        Path::new(SYS_BLOCK_PATH),
        Path::new(DEV_PATH),
        IMAGE_DISK_SERIAL,
        DISK_DISCOVERY_TIMEOUT,
    )?;
    ensure!(
        cw_device != seed_device && staging_device != seed_device && cw_device != staging_device,
        "an OCI pull boot's seed, runtime, and staging disks must be distinct"
    );
    validate_block_device(&cw_device)?;
    validate_block_device(&staging_device)?;

    // No persistent state disk: boot stages live in memory for this one boot.
    create_dir(Path::new(STATE_MOUNT_PATH), 0o700)?;
    mount_fs(
        "tmpfs",
        STATE_MOUNT_PATH,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0700,size=1m",
    )
    .context("mount the OCI pull guest's in-memory state")?;
    for directory in OCI_PULL_GUEST_DIRS {
        create_dir(Path::new(directory), 0o700)?;
    }

    mount_fs(
        staging_device
            .to_str()
            .context("the staging image disk path is not UTF-8")?,
        IMAGE_DISK_MOUNT,
        "ext4",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME,
        "errors=remount-ro",
    )
    .context("mount the staging image disk")?;
    let cw_catalog = mount_cw_runtime_catalog(&cw_device, catalog_sha, true)?;
    let active_cw = cw_catalog.active().map_err(anyhow::Error::msg)?;
    let cw_binary = Path::new(CW_RUNTIME_SOURCE)
        .join(&active_cw.payload.sha256)
        .join("cw");

    // Bring up the isolated network namespace (eth0 over vsock to host worker),
    // configure cwegress0 + broker routing, publish /etc/resolv.conf, and bind
    // the control vsock listener BEFORE advertising `RootMounted`. That ensures
    // a golden Phase-1 pull VM snapshot paused on `RootMounted` never freezes
    // mid-network-init with an active monotonic deadline (which would fire
    // immediately on kvm-clock resume and power off the restored VM).
    let _network_agent = spawn_guest_network_agent()?;
    hosted::broker::make_shared_egress_path(0)?;

    create_dir(Path::new("/etc"), 0o755)?;
    write_durable(
        Path::new("/etc/resolv.conf"),
        format!("nameserver {NETWORK_GATEWAY_ADDRESS}\noptions timeout:2 attempts:3\n").as_bytes(),
        0o444,
    )
    .context("publish OCI pull guest resolver configuration")?;

    let (control_runtime, control_listener) = bind_pull_control_listener()?;
    start_boot_progress(seed, GuestBootStage::RootMounted)?;

    let pull = receive_pull_request(&control_runtime, control_listener, seed)?;
    write_durable(
        Path::new(OCI_PULL_TOKEN_PATH),
        pull.egress_token.as_bytes(),
        0o600,
    )
    .context("write OCI pull egress token")?;
    let erofs_files = if pull.erofs_enabled {
        let upload_key = crate::erofs_layer::ErofsUploadKey::derive(
            seed.auth_token(),
            seed.vm_id(),
            seed.generation(),
        )
        .context("derive EROFS upload key")?;
        write_durable(
            Path::new(OCI_PULL_EROFS_KEY_PATH),
            upload_key.to_hex().as_bytes(),
            0o600,
        )
        .context("write EROFS upload key")?;
        let cached_body = pull.cached_erofs_layers.join("\n");
        write_durable(
            Path::new(OCI_PULL_EROFS_CACHED_PATH),
            cached_body.as_bytes(),
            0o600,
        )
        .context("write cached EROFS layer hints")?;
        true
    } else {
        false
    };
    record_boot_stage("setup-header-ready")?;

    let status = run_pull_helper(&cw_binary, &pull, erofs_files)?;
    let _ = std::fs::remove_file(OCI_PULL_TOKEN_PATH);
    let _ = std::fs::remove_file(OCI_PULL_EROFS_KEY_PATH);
    let _ = std::fs::remove_file(OCI_PULL_EROFS_CACHED_PATH);
    if !status.success() {
        let _ = record_boot_stage("setup-apply-failed");
        anyhow::bail!("OCI pull helper exited with status {status}");
    }
    ensure!(
        Path::new(IMAGE_DISK_MOUNT).join(COMPLETION_FILE).is_file(),
        "OCI pull helper exited 0 without publishing the image disk completion marker"
    );
    // `StreamingImageDiskUnpacker::finish` already ran `syncfs` on
    // `IMAGE_DISK_MOUNT` and fsynced `config.json`, `meta.json`, and
    // `rootfs.complete`; avoid a global `sync()` that would flush the
    // disposable scratch disk right before the host deletes it.
    record_boot_stage("root-layers-ready")?;
    image_build::wait_until_ready_served();
    power_off()
}

fn bind_pull_control_listener() -> Result<(tokio::runtime::Runtime, VsockListener)> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("start OCI pull control runtime")?;
    let listener = runtime.block_on(async {
        VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, HOSTED_CONTROL_VSOCK_PORT))
            .context("bind OCI pull control listener")
    })?;
    Ok((runtime, listener))
}

fn receive_pull_request(
    runtime: &tokio::runtime::Runtime,
    listener: VsockListener,
    seed: &Seed,
) -> Result<HostedOciPull> {
    let key = HostedControlKey::derive(seed.auth_token(), seed.vm_id(), seed.generation())
        .context("derive OCI pull control key")?;
    runtime.block_on(async move {
        // Parked warm Phase-1 pull VMs may sit idle until claimed or terminated
        // by the host, so accept indefinitely while enforcing per-connection IO
        // timeouts inside `handle_control_connection`.
        loop {
            let (stream, peer) = listener
                .accept()
                .await
                .context("accept OCI pull control connection")?;
            if peer.cid() != tokio_vsock::VMADDR_CID_HOST {
                continue;
            }
            if let Ok(Some(pull)) = handle_control_connection(stream, &key).await {
                return Ok(pull);
            }
        }
    })
}

async fn handle_control_connection(
    mut stream: VsockStream,
    key: &HostedControlKey,
) -> Result<Option<HostedOciPull>> {
    let mut challenge = [0_u8; crate::hosted_control::HOSTED_CHALLENGE_LEN];
    super::checkpoint::fill_random(&mut challenge)?;
    let hello: [u8; HOSTED_HELLO_LEN] = encode_hello(&challenge);
    tokio::time::timeout(REQUEST_IO_TIMEOUT, stream.write_all(&hello))
        .await
        .context("write OCI pull hello timed out")?
        .context("write OCI pull hello")?;

    let mut frame = vec![0_u8; HOSTED_REQUEST_HEADER_LEN];
    tokio::time::timeout(REQUEST_IO_TIMEOUT, stream.read_exact(&mut frame))
        .await
        .context("read OCI pull header timed out")?
        .context("read OCI pull header")?;
    let payload_len = HostedMessage::payload_len(&frame).context("decode OCI pull header")?;
    frame.resize(HOSTED_REQUEST_HEADER_LEN + payload_len + 32, 0);
    tokio::time::timeout(
        REQUEST_IO_TIMEOUT,
        stream.read_exact(&mut frame[HOSTED_REQUEST_HEADER_LEN..]),
    )
    .await
    .context("read OCI pull body timed out")?
    .context("read OCI pull body")?;

    let message =
        HostedMessage::decode(&frame, key, &challenge).context("verify OCI pull message")?;
    let (applied, pull) = match message {
        HostedMessage::OciPull(pull) => (true, Some(pull)),
        _ => (false, None),
    };
    let reply = encode_reply(key, &challenge, applied);
    tokio::time::timeout(REQUEST_IO_TIMEOUT, stream.write_all(&reply))
        .await
        .context("write OCI pull reply timed out")?
        .context("write OCI pull reply")?;
    Ok(pull)
}

fn run_pull_helper(
    cw_binary: &Path,
    pull: &HostedOciPull,
    erofs_enabled: bool,
) -> Result<std::process::ExitStatus> {
    let netns = std::fs::File::open(NETWORK_NAMESPACE_PATH)
        .context("open workspace network namespace for OCI pull helper")?;
    let netns_fd = netns.as_raw_fd();

    let mut cmd = Command::new(cw_binary);
    cmd.arg("__guest-oci-pull")
        .arg("--image")
        .arg(&pull.image_reference)
        .arg("--image-dir")
        .arg(IMAGE_DISK_MOUNT)
        .arg("--build-id")
        .arg(&pull.build_id)
        .arg("--egress-stream-addr")
        .arg(&pull.egress_stream_addr)
        .arg("--egress-token-file")
        .arg(OCI_PULL_TOKEN_PATH)
        .arg("--pod-uid")
        .arg(pull.pod_uid.to_string());
    if let Some(dns) = pull.cluster_dns_ip.as_deref() {
        cmd.arg("--cluster-dns-ip").arg(dns);
    }
    if let Some(mirror) = pull.oci_mirror_addr.as_deref() {
        cmd.arg("--oci-mirror-addr").arg(mirror);
    }
    if erofs_enabled {
        cmd.arg("--erofs-upload-key-file")
            .arg(OCI_PULL_EROFS_KEY_PATH)
            .arg("--cached-erofs-layers-file")
            .arg(OCI_PULL_EROFS_CACHED_PATH);
    }
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // SAFETY: `pre_exec` performs only async-signal-safe `setns` into the
    // verified workspace network namespace fd owned by `netns` until spawn
    // returns.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setns(netns_fd, libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("spawn cw __guest-oci-pull")?;
    drop(netns);
    child.wait().context("wait for cw __guest-oci-pull")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Single-level `create_dir` in the Phase 1 initramfs starts with only
    /// `/run` and `/state` mounted; every directory in `OCI_PULL_GUEST_DIRS`
    /// must therefore have its parent created earlier in the list.
    #[test]
    fn oci_pull_guest_dirs_create_cleanly_without_preexisting_run_codewire() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("run")).unwrap();
        std::fs::create_dir(root.path().join("state")).unwrap();
        for directory in OCI_PULL_GUEST_DIRS {
            let relative = directory.strip_prefix('/').unwrap();
            let target = root.path().join(relative);
            std::fs::create_dir(&target).unwrap_or_else(|err| {
                panic!("create {directory} failed (missing parent?): {err}");
            });
        }
    }

    /// The host golden-snapshot readiness probe sends a zeroed header to close
    /// the probe connection cleanly before pausing the template VM; verify the
    /// header decoder rejects it immediately as invalid magic.
    #[test]
    fn control_listener_probe_abort_header_is_rejected_immediately() {
        let abort_header = [0_u8; HOSTED_REQUEST_HEADER_LEN];
        assert!(HostedMessage::payload_len(&abort_header).is_err());
    }
}
