//! Online ext4 expansion for the guest `/state` (`CWSTATE1`) filesystem after
//! host-side Cloud Hypervisor `PUT /api/v1/vm.resize-disk` (#9109).
//!
//! When a universal XFS warm standby booted at a smaller base virtual disk
//! ceiling (32 GiB) is claimed for a larger requested disk size, or when a
//! running VM receives `grow-disk`, the host grows `state.raw` via
//! `vm.resize-disk` and sends `HostedMessage::ResizeStateFilesystem`. Guest
//! PID 1 waits briefly for the virtio-blk config-change notification to update
//! the kernel block device size, then expands `/state` online using `resize2fs`
//! when installed or directly via Linux `EXT4_IOC_RESIZE_FS`.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::STATE_DISK_SERIAL;

/// Linux `EXT4_SUPER_MAGIC` (`<linux/magic.h>`).
const EXT4_SUPER_MAGIC: i64 = 0xEF53;

/// `_IOW('f', 16, __u64)` on x86_64 and aarch64 Linux (`<linux/fs.h>`).
pub(crate) const EXT4_IOC_RESIZE_FS: u32 = 0x4008_6610;

/// `_IOR(0x12, 114, size_t)` (`BLKGETSIZE64`) on 64-bit Linux (`<linux/fs.h>`).
pub(crate) const BLKGETSIZE64: u32 = 0x8008_1272;

/// Maximum time to wait for the guest kernel's `virtio_blk` driver to surface
/// the enlarged device capacity after host-side `vm.resize-disk`.
const BLOCK_SIZE_POLL_TIMEOUT: Duration = Duration::from_secs(2);
const BLOCK_SIZE_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// Candidate paths for a trusted initramfs `resize2fs` binary inside the guest.
/// Tenant-writable paths such as `/workload/*` or `/state/*` are strictly
/// forbidden so guest PID 1 never executes untrusted tenant binaries.
const RESIZE2FS_CANDIDATES: &[&str] = &["/usr/sbin/resize2fs", "/sbin/resize2fs"];

/// Compute the target ext4 filesystem block count from a block device size in
/// bytes and the mounted filesystem's block size.
pub(crate) fn compute_target_blocks(device_bytes: u64, block_size: u64) -> Result<u64> {
    if block_size == 0 || !block_size.is_power_of_two() {
        bail!("invalid ext4 block size {block_size}");
    }
    let blocks = device_bytes / block_size;
    if blocks == 0 {
        bail!("device size {device_bytes} bytes is smaller than one {block_size}-byte block");
    }
    Ok(blocks)
}

/// Verify that the opened `/state` mount directory is a real ext4 filesystem
/// backed by the exact `CWSTATE1` block device (`st_dev == st_rdev`).
fn verify_state_mount_matches_block_device(
    fs_type: i64,
    state_st_dev: u64,
    dev_is_block: bool,
    dev_st_rdev: u64,
) -> Result<()> {
    if !dev_is_block {
        bail!("CWSTATE1 target path is not a block device");
    }
    if fs_type != EXT4_SUPER_MAGIC {
        bail!(
            "refusing online resize on non-ext4 {} filesystem (f_type=0x{:x})",
            super::STATE_MOUNT_PATH,
            fs_type
        );
    }
    if state_st_dev != dev_st_rdev {
        bail!(
            "refusing online resize: {} st_dev ({state_st_dev}) does not match CWSTATE1 st_rdev ({dev_st_rdev})",
            super::STATE_MOUNT_PATH
        );
    }
    Ok(())
}

/// Expand the mounted `/state` (`CWSTATE1`) ext4 filesystem online to fill the
/// live virtio-blk device capacity (at least `target_bytes`).
pub(super) fn resize_state_filesystem_online(target_bytes: u64) -> Result<()> {
    let dev_path = super::disks::find_disk_by_serial(
        Path::new(super::SYS_BLOCK_PATH),
        Path::new("/dev"),
        STATE_DISK_SERIAL,
    )
    .context("locate CWSTATE1 block device for online resize")?;

    let (device_bytes, dev_rdev) = wait_for_block_device_bytes(&dev_path, target_bytes)?;
    let state_dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(super::STATE_MOUNT_PATH)
        .with_context(|| format!("open {} for online ext4 resize", super::STATE_MOUNT_PATH))?;

    let state_meta = state_dir
        .metadata()
        .with_context(|| format!("fstat {} before online resize", super::STATE_MOUNT_PATH))?;
    let state_fs = rustix::fs::fstatfs(&state_dir)
        .with_context(|| format!("fstatfs {} before online resize", super::STATE_MOUNT_PATH))?;
    verify_state_mount_matches_block_device(state_fs.f_type, state_meta.dev(), true, dev_rdev)?;

    let stat = rustix::fs::fstatvfs(&state_dir)
        .with_context(|| format!("fstatvfs {} before online resize", super::STATE_MOUNT_PATH))?;
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    let target_blocks = compute_target_blocks(device_bytes, block_size)?;
    if stat.f_blocks >= target_blocks {
        return Ok(());
    }

    // Prefer the direct in-kernel `EXT4_IOC_RESIZE_FS` ioctl (no fork/exec,
    // ~42ms for 44 GiB -> 132 GiB), falling back to `resize2fs` only if the
    // ioctl is rejected by the kernel.
    if let Err(ioctl_err) = ext4_ioc_resize_fs(state_dir.as_raw_fd(), target_blocks) {
        if let Some(resize2fs_bin) = find_resize2fs_binary() {
            let output = Command::new(resize2fs_bin)
                .arg(&dev_path)
                .output()
                .with_context(|| {
                    format!(
                        "spawn {} {} after EXT4_IOC_RESIZE_FS failed ({ioctl_err:#})",
                        resize2fs_bin.display(),
                        dev_path.display()
                    )
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!(
                    "{} {} failed with {} after EXT4_IOC_RESIZE_FS failed ({ioctl_err:#}): {}",
                    resize2fs_bin.display(),
                    dev_path.display(),
                    output.status,
                    stderr.trim()
                );
            }
        } else {
            return Err(ioctl_err);
        }
    }

    let after = rustix::fs::fstatvfs(&state_dir)
        .with_context(|| format!("fstatvfs {} after online resize", super::STATE_MOUNT_PATH))?;
    if after.f_blocks < target_blocks {
        // ext4 reserves a small metadata margin when growing online; allow
        // growth that reached at least 95% of target_blocks and strictly grew.
        let min_expected = target_blocks.saturating_mul(95) / 100;
        if after.f_blocks <= stat.f_blocks || after.f_blocks < min_expected {
            bail!(
                "online ext4 resize on {} did not expand blocks as expected (before={}, after={}, target={})",
                super::STATE_MOUNT_PATH,
                stat.f_blocks,
                after.f_blocks,
                target_blocks
            );
        }
    }
    Ok(())
}

fn find_resize2fs_binary() -> Option<&'static Path> {
    RESIZE2FS_CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
}

fn wait_for_block_device_bytes(dev_path: &Path, target_bytes: u64) -> Result<(u64, u64)> {
    let deadline = Instant::now() + BLOCK_SIZE_POLL_TIMEOUT;
    loop {
        let (size, rdev) = read_block_device_bytes(dev_path)?;
        if size >= target_bytes {
            return Ok((size, rdev));
        }
        if Instant::now() >= deadline {
            bail!(
                "block device {} size {} bytes did not reach expected {} bytes within {}ms",
                dev_path.display(),
                size,
                target_bytes,
                BLOCK_SIZE_POLL_TIMEOUT.as_millis()
            );
        }
        thread::sleep(BLOCK_SIZE_POLL_INTERVAL);
    }
}

fn read_block_device_bytes(dev_path: &Path) -> Result<(u64, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dev_path)
        .with_context(|| format!("open block device {}", dev_path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("fstat block device {}", dev_path.display()))?;
    if !meta.file_type().is_block_device() {
        bail!(
            "refusing BLKGETSIZE64 on non-block device {}",
            dev_path.display()
        );
    }
    let mut size_bytes: u64 = 0;
    // SAFETY: `BLKGETSIZE64` writes a single `u64` into `size_bytes` for an
    // open block device descriptor. `as _` matches `c_ulong` on glibc and
    // `c_int` on musl (the guest's libc).
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64 as _, &mut size_bytes) };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("BLKGETSIZE64 on {}", dev_path.display()));
    }
    Ok((size_bytes, meta.rdev()))
}

fn ext4_ioc_resize_fs(state_dir_fd: i32, target_blocks: u64) -> Result<()> {
    let blocks = target_blocks;
    // SAFETY: `EXT4_IOC_RESIZE_FS` reads a single `const __u64` pointing to
    // the desired block count on a valid open ext4 directory descriptor.
    // `as _` matches `c_ulong` on glibc and `c_int` on musl (the guest's libc).
    let rc = unsafe { libc::ioctl(state_dir_fd, EXT4_IOC_RESIZE_FS as _, &blocks) };
    if rc < 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!("EXT4_IOC_RESIZE_FS to {target_blocks} blocks on /state failed")
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_linux_kernel_abi() {
        // _IOW('f', 16, __u64): dir=1 (write), size=8, type='f'(0x66), nr=16(0x10).
        let expected_resize = (1_u32 << 30) | (8_u32 << 16) | (u32::from(b'f') << 8) | 16_u32;
        assert_eq!(EXT4_IOC_RESIZE_FS, expected_resize);

        // _IOR(0x12, 114, u64): dir=2 (read), size=8, type=0x12, nr=114(0x72).
        let expected_blkgetsize = (2_u32 << 30) | (8_u32 << 16) | (0x12_u32 << 8) | 114_u32;
        assert_eq!(BLKGETSIZE64, expected_blkgetsize);
    }

    #[test]
    fn compute_target_blocks_validates_block_size_and_computes_exact_count() {
        // 120 GiB with 4 KiB ext4 blocks = 31_457_280 blocks.
        let gib_120 = 120_u64 * 1024 * 1024 * 1024;
        assert_eq!(compute_target_blocks(gib_120, 4096).unwrap(), 31_457_280);

        // Rejects zero or non-power-of-two block sizes and undersized devices.
        assert!(compute_target_blocks(gib_120, 0).is_err());
        assert!(compute_target_blocks(gib_120, 3000).is_err());
        assert!(compute_target_blocks(2048, 4096).is_err());
    }

    #[test]
    fn state_mount_and_block_device_guards_enforce_ext4_rdev_and_nofollow() {
        // Exact ext4 + block device + st_dev == st_rdev passes.
        assert!(
            verify_state_mount_matches_block_device(EXT4_SUPER_MAGIC, 2531, true, 2531).is_ok()
        );
        // Non-ext4 filesystem (e.g. tmpfs 0x01021994) is refused.
        assert!(verify_state_mount_matches_block_device(0x0102_1994, 2531, true, 2531).is_err());
        // Mismatched st_dev vs st_rdev (bind-mount or wrong device) is refused.
        assert!(
            verify_state_mount_matches_block_device(EXT4_SUPER_MAGIC, 2532, true, 2531).is_err()
        );
        // Non-block device is refused.
        assert!(
            verify_state_mount_matches_block_device(EXT4_SUPER_MAGIC, 2531, false, 2531).is_err()
        );

        // `read_block_device_bytes` refuses both regular files and symlinks (`O_NOFOLLOW`).
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("fake-blk");
        std::fs::write(&regular, b"not a block device").unwrap();
        let regular_err = read_block_device_bytes(&regular).unwrap_err();
        assert!(
            regular_err.to_string().contains("non-block device"),
            "unexpected error for regular file: {regular_err:#}"
        );
        let symlink = dir.path().join("blk-link");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert!(
            read_block_device_bytes(&symlink).is_err(),
            "symlink to device path must be rejected via O_NOFOLLOW"
        );
    }

    #[test]
    fn resize2fs_candidates_never_include_untrusted_workload_or_state_paths() {
        assert!(!RESIZE2FS_CANDIDATES.is_empty());
        for candidate in RESIZE2FS_CANDIDATES {
            assert!(
                !candidate.starts_with("/workload")
                    && !candidate.starts_with("/state")
                    && !candidate.starts_with("/tmp"),
                "guest PID 1 must never execute binaries from untrusted path {candidate}"
            );
            assert!(
                *candidate == "/usr/sbin/resize2fs" || *candidate == "/sbin/resize2fs",
                "unexpected resize2fs candidate path {candidate}"
            );
        }
    }
}
