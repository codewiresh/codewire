//! Guest-side discovery, first-use ext4 formatting, and mounting for persistent
//! `virtio-blk` volumes (`CWVOL0..CWVOL3`).

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context as _, Result, bail, ensure};

use super::{
    CW_RUNTIME_DISK_SERIAL, DEV_PATH, DISK_DISCOVERY_TIMEOUT, DOCKER_DISK_SERIAL, ROOT_DISK_SERIAL,
    SEED_DISK_SERIAL, STATE_DISK_SERIAL, SYS_BLOCK_PATH, create_dir, lchown, mount_fs,
    validate_block_device, wait_for_disk_by_serial,
};
use crate::confidential::mkfs_ext4::format_ext4;
use crate::image_disk::IMAGE_DISK_SERIAL;
use crate::volumes::{HostedVolumeMount, validate_volume_mounts};

const HOSTED_VOLUMES_ROOT: &str = "/run/codewire/volumes";
const EXT4_SUPERBLOCK_MAGIC_OFFSET: usize = 0x438;
const EXT4_SUPER_MAGIC: [u8; 2] = [0x53, 0xEF]; // 0xEF53 little-endian
const PROBE_BYTES: usize = 2048;

/// Linux `BLKGETSIZE64` ioctl (`_IOR(0x12, 114, size_t)`).
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MountedVolume {
    pub(super) source_path: String,
    pub(super) mount_path: String,
    pub(super) read_only: bool,
}

static MOUNTED_VOLUMES: OnceLock<Vec<MountedVolume>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VolumeFsProbe {
    Ext4,
    Blank,
    Unknown,
}

fn classify_volume_header(header: &[u8]) -> VolumeFsProbe {
    if header.len() >= EXT4_SUPERBLOCK_MAGIC_OFFSET + 2
        && header[EXT4_SUPERBLOCK_MAGIC_OFFSET..EXT4_SUPERBLOCK_MAGIC_OFFSET + 2]
            == EXT4_SUPER_MAGIC
    {
        return VolumeFsProbe::Ext4;
    }
    if header.iter().all(|&b| b == 0) {
        return VolumeFsProbe::Blank;
    }
    VolumeFsProbe::Unknown
}

fn inspect_device_fs(path: &Path) -> Result<VolumeFsProbe> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("open volume block device {} for probe", path.display()))?;
    let mut buf = [0u8; PROBE_BYTES];
    file.read_exact(&mut buf)
        .with_context(|| format!("read first {PROBE_BYTES} bytes of {}", path.display()))?;
    Ok(classify_volume_header(&buf))
}

fn block_device_size_bytes(path: &Path) -> Result<u64> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("open volume block device {} for size", path.display()))?;
    let mut size: u64 = 0;
    // SAFETY: `BLKGETSIZE64` writes a single `u64` into `size` for a valid block device fd.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64, &mut size) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("BLKGETSIZE64 on {}", path.display()));
    }
    Ok(size)
}

fn random_uuid_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    if let Ok(mut urandom) = fs::File::open("/dev/urandom") {
        let _ = urandom.read_exact(&mut bytes);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

fn format_blank_volume(path: &Path, serial: &str) -> Result<()> {
    let total_bytes = block_device_size_bytes(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| {
            format!(
                "open volume block device {} for ext4 format",
                path.display()
            )
        })?;
    file.seek(SeekFrom::Start(0))
        .context("seek volume device to start")?;
    format_ext4(&mut file, total_bytes, random_uuid_bytes(), serial)
        .with_context(|| format!("format ext4 on volume {serial} ({})", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync formatted volume {serial}"))?;
    Ok(())
}

fn system_disk_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for serial in [
        SEED_DISK_SERIAL,
        STATE_DISK_SERIAL,
        ROOT_DISK_SERIAL,
        DOCKER_DISK_SERIAL,
        CW_RUNTIME_DISK_SERIAL,
        IMAGE_DISK_SERIAL,
    ] {
        if let Ok(path) = super::disks::find_disk_by_serial(
            Path::new(SYS_BLOCK_PATH),
            Path::new(DEV_PATH),
            serial,
        ) {
            paths.push(path);
        }
    }
    paths
}

/// Discovers, validates, formats-on-first-use, and mounts every persistent
/// volume specified in `HostedSettings`, recording the guest mount points for
/// OCI container bind-mount injection.
pub(super) fn mount_hosted_volumes(mounts: &[HostedVolumeMount], uid: u32, gid: u32) -> Result<()> {
    if mounts.is_empty() {
        return Ok(());
    }
    validate_volume_mounts(mounts).context("validate hosted persistent volume mounts")?;
    create_dir(Path::new(HOSTED_VOLUMES_ROOT), 0o700)?;

    let mut seen_devices = system_disk_paths();
    let mut mounted = Vec::with_capacity(mounts.len());

    for spec in mounts {
        let device = wait_for_disk_by_serial(
            Path::new(SYS_BLOCK_PATH),
            Path::new(DEV_PATH),
            &spec.serial,
            DISK_DISCOVERY_TIMEOUT,
        )
        .with_context(|| format!("discover persistent volume disk {}", spec.serial))?;
        ensure!(
            !seen_devices.contains(&device),
            "persistent volume disk {} ({}) collides with another guest disk",
            spec.serial,
            device.display()
        );
        validate_block_device(&device)?;
        seen_devices.push(device.clone());

        let freshly_formatted = match inspect_device_fs(&device)? {
            VolumeFsProbe::Ext4 => false,
            VolumeFsProbe::Blank => {
                ensure!(
                    !spec.read_only,
                    "read-only persistent volume {} is unformatted",
                    spec.serial
                );
                format_blank_volume(&device, &spec.serial)?;
                true
            }
            VolumeFsProbe::Unknown => {
                bail!(
                    "persistent volume {} ({}) does not contain a valid ext4 filesystem",
                    spec.serial,
                    device.display()
                );
            }
        };

        let target = format!("{HOSTED_VOLUMES_ROOT}/{}", spec.serial);
        create_dir(Path::new(&target), 0o700)?;
        let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
        if spec.read_only {
            flags |= libc::MS_RDONLY;
        }
        let device_str = device
            .to_str()
            .context("volume block device path is not UTF-8")?;
        mount_fs(device_str, &target, "ext4", flags, "")
            .with_context(|| format!("mount persistent volume {} at {target}", spec.serial))?;

        if freshly_formatted {
            // Set initial root ownership to the workspace user (UID 1000) so
            // both default non-root workloads and root can write immediately
            // without touching permissions on subsequent reattaches.
            let target_path = Path::new(&target);
            lchown(target_path, uid, gid)
                .with_context(|| format!("chown freshly formatted volume {} root", spec.serial))?;
            fs::set_permissions(target_path, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("chmod freshly formatted volume {} root", spec.serial))?;
        }

        mounted.push(MountedVolume {
            source_path: target,
            mount_path: spec.mount_path.clone(),
            read_only: spec.read_only,
        });
    }

    let _ = MOUNTED_VOLUMES.set(mounted);
    Ok(())
}

/// OCI container bind-mount specifications for all mounted persistent volumes.
pub(super) fn container_mounts() -> Vec<serde_json::Value> {
    let Some(mounted) = MOUNTED_VOLUMES.get() else {
        return Vec::new();
    };
    render_container_mounts(mounted)
}

pub(super) fn render_container_mounts(mounted: &[MountedVolume]) -> Vec<serde_json::Value> {
    mounted
        .iter()
        .map(|vol| {
            let access = if vol.read_only { "ro" } else { "rw" };
            serde_json::json!({
                "destination": vol.mount_path,
                "type": "none",
                "source": vol.source_path,
                "options": ["rbind", access, "nosuid", "nodev"]
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_blank_ext4_and_unknown_headers() {
        let blank = vec![0u8; PROBE_BYTES];
        assert_eq!(classify_volume_header(&blank), VolumeFsProbe::Blank);

        let mut ext4 = vec![0u8; PROBE_BYTES];
        ext4[EXT4_SUPERBLOCK_MAGIC_OFFSET] = 0x53;
        ext4[EXT4_SUPERBLOCK_MAGIC_OFFSET + 1] = 0xEF;
        assert_eq!(classify_volume_header(&ext4), VolumeFsProbe::Ext4);

        let mut garbage = vec![0u8; PROBE_BYTES];
        garbage[0] = 0xAA;
        assert_eq!(classify_volume_header(&garbage), VolumeFsProbe::Unknown);
    }

    #[test]
    fn renders_oci_bind_mounts_with_nosuid_nodev_and_access_mode() {
        let mounts = render_container_mounts(&[
            MountedVolume {
                source_path: "/run/codewire/volumes/CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
            },
            MountedVolume {
                source_path: "/run/codewire/volumes/CWVOL1".into(),
                mount_path: "/mnt/shared".into(),
                read_only: true,
            },
        ]);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0]["destination"], "/mnt/data");
        assert_eq!(mounts[0]["source"], "/run/codewire/volumes/CWVOL0");
        assert_eq!(
            mounts[0]["options"],
            serde_json::json!(["rbind", "rw", "nosuid", "nodev"])
        );
        assert_eq!(mounts[1]["destination"], "/mnt/shared");
        assert_eq!(
            mounts[1]["options"],
            serde_json::json!(["rbind", "ro", "nosuid", "nodev"])
        );
    }
}
