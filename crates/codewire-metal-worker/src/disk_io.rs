//! O(1) CoW reflink cloning (`FICLONE`) with sparse-copy fallback and
//! `O_DIRECT` / `io_uring` capability probing for `cw-metal-worker` (#8109).
//!
//! Both Dev and Prod Talos hosts back `/var` with XFS (`reflink=1`, `O_DIRECT`
//! capable) while `cw-metal-worker` runs unprivileged under SELinux `pod_t`.
//! Regular file-backed disks on XFS (or btrfs/ext4) can therefore use:
//!
//! 1. Linux `ioctl(FICLONE)` for O(1) CoW disk, snapshot, and warm-base clones,
//!    falling back to `SEEK_DATA`/`SEEK_HOLE` sparse copies on filesystems
//!    without reflink support (ext4, tmpfs, cross-device copies).
//! 2. Cloud Hypervisor `direct=on,sparse=on` (with default-on `io_uring`) when
//!    the backing path is either a raw block device or a 4 KiB-aligned regular
//!    file on an `O_DIRECT`-capable filesystem, cleanly falling back to
//!    buffered I/O on filesystems that reject `O_DIRECT` (such as `tmpfs`).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::FileExt as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd as _;

/// Cloud Hypervisor `direct=on` raw disk images require 4 KiB alignment so
/// `O_DIRECT` tail reads/writes never fail with `EINVAL`.
pub const DIRECT_IO_ALIGNMENT_BYTES: u64 = 4096;

/// Cloud Hypervisor `--disk` option prefix enabled for raw block devices and
/// 4 KiB-aligned regular files on `O_DIRECT`-capable filesystems.
///
/// Cloud Hypervisor v55 enables Linux `io_uring` by default and rejects
/// `disable_io_uring` as an unknown `--disk` option.
pub const CLOUD_HYPERVISOR_DIRECT_DISK_OPTS: &str = "direct=on,sparse=on,";

/// Linux `FICLONE` ioctl (`_IOW(0x94, 9, int)` = `0x4004_9409`).
#[cfg(target_os = "linux")]
const FICLONE: libc::c_ulong = 0x4004_9409;

/// Maximum chunk size for a single `copy_file_range(2)` call (1 GiB).
#[cfg(target_os = "linux")]
const COPY_FILE_RANGE_CHUNK: usize = 1 << 30;

/// Fallback `pread`/`pwrite` buffer size when `copy_file_range(2)` is
/// unavailable (1 MiB).
#[cfg(target_os = "linux")]
const SPARSE_FALLBACK_BUFFER_BYTES: usize = 1 << 20;

/// Mechanism used by [`clone_fd_reflink_or_sparse`] and
/// [`copy_regular_reflink_or_sparse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneMode {
    /// Filesystem-native O(1) CoW extent sharing via `ioctl(FICLONE)`.
    Reflink,
    /// Extent-aware sparse copy (`SEEK_DATA`/`SEEK_HOLE`) preserving holes.
    SparseCopy,
}

impl CloneMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reflink => "reflink",
            Self::SparseCopy => "sparse_copy",
        }
    }
}

/// Returns `true` when `err` indicates that `FICLONE` is unsupported for this
/// source/destination pair (non-reflink FS such as ext4/tmpfs, cross-mount
/// `EXDEV`, or unsupported ioctl) and the caller should fall back to a sparse
/// copy rather than aborting.
pub fn is_reflink_unsupported(err: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    if err.raw_os_error() == Some(libc::ENOTSUP) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOTTY | libc::ENOSYS)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        true
    }
}

/// Attempt an O(1) CoW reflink clone of `src` into `dst` via Linux `FICLONE`.
#[cfg(target_os = "linux")]
fn try_ficlone(src: &File, dst: &File) -> io::Result<()> {
    // SAFETY: `dst` and `src` are live open file descriptors; `FICLONE` takes
    // `src`'s fd integer by value and returns 0 on success or -1 with errno.
    let rc = unsafe {
        libc::ioctl(
            dst.as_raw_fd(),
            FICLONE as _,
            src.as_raw_fd() as libc::c_long,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Clone `src` into an already-opened empty `dst` file descriptor using Linux
/// `FICLONE` when supported, otherwise falling back to an extent-preserving
/// sparse copy (`SEEK_DATA`/`SEEK_HOLE`).
pub fn clone_fd_reflink_or_sparse(src: &File, dst: &File) -> io::Result<(u64, CloneMode)> {
    #[cfg(target_os = "linux")]
    {
        match try_ficlone(src, dst) {
            Ok(()) => return Ok((src.metadata()?.len(), CloneMode::Reflink)),
            Err(err) if is_reflink_unsupported(&err) => {}
            Err(err) => return Err(err),
        }
        let len = sparse_copy_fd(src, dst)?;
        Ok((len, CloneMode::SparseCopy))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut src_ref = src;
        let mut dst_ref = dst;
        let copied = io::copy(&mut src_ref, &mut dst_ref)?;
        Ok((copied, CloneMode::SparseCopy))
    }
}

/// Copy a regular file at `src` (refusing symlinks and non-regular files) into
/// a newly created file at `dst` with permissions `mode`, using Linux `FICLONE`
/// CoW reflink when supported and falling back to an extent-preserving sparse
/// copy. Removes any partially created `dst` on failure.
pub fn copy_regular_reflink_or_sparse(
    src: &Path,
    dst: &Path,
    mode: u32,
    sync: bool,
) -> io::Result<(u64, CloneMode)> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file {}", src.display()),
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    let src_file = {
        #[cfg(target_os = "linux")]
        {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(src)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            File::open(src)?
        }
    };

    let dst_file = {
        #[cfg(target_os = "linux")]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dst)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            OpenOptions::new().create_new(true).write(true).open(dst)?
        }
    };

    let result = (|| {
        dst_file.set_permissions(fs::Permissions::from_mode(mode))?;
        let cloned = clone_fd_reflink_or_sparse(&src_file, &dst_file)?;
        if sync {
            dst_file.sync_all()?;
        }
        Ok(cloned)
    })();

    if result.is_err() {
        drop(dst_file);
        let _ = fs::remove_file(dst); // best-effort cleanup of partial clone
    }
    result
}

/// Copy only allocated data ranges from `src` to `dst` using `SEEK_DATA` and
/// `SEEK_HOLE`, preserving sparse holes and the exact logical file length.
#[cfg(target_os = "linux")]
fn sparse_copy_fd(src: &File, dst: &File) -> io::Result<u64> {
    let length = src.metadata()?.len();
    let mut offset = 0u64;
    while offset < length {
        let Some(start) = seek_sparse(src, offset, libc::SEEK_DATA)? else {
            break;
        };
        let end = seek_sparse(src, start, libc::SEEK_HOLE)?
            .unwrap_or(length)
            .min(length);
        copy_range_fd(src, dst, start, end)?;
        offset = end;
    }
    dst.set_len(length)?;
    Ok(length)
}

#[cfg(target_os = "linux")]
fn seek_sparse(file: &File, offset: u64, whence: libc::c_int) -> io::Result<Option<u64>> {
    let off = libc::off_t::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sparse seek offset overflow"))?;
    // SAFETY: `file` is a live open descriptor; `lseek` does not dereference
    // any pointers.
    let rc = unsafe { libc::lseek(file.as_raw_fd(), off, whence) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(None);
        }
        return Err(err);
    }
    u64::try_from(rc)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative lseek offset"))
}

#[cfg(target_os = "linux")]
fn copy_range_fd(src: &File, dst: &File, start: u64, end: u64) -> io::Result<()> {
    let mut pos = start;
    while pos < end {
        let remaining = usize::try_from(end - pos).unwrap_or(COPY_FILE_RANGE_CHUNK);
        let chunk = remaining.min(COPY_FILE_RANGE_CHUNK);
        let mut src_off = libc::loff_t::try_from(pos)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "copy offset overflow"))?;
        let mut dst_off = src_off;
        // SAFETY: `src` and `dst` are live open descriptors; `src_off` and
        // `dst_off` are valid aligned pointers to initialized `loff_t` values.
        let rc = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                &mut src_off,
                dst.as_raw_fd(),
                &mut dst_off,
                chunk,
                0,
            )
        };
        if rc > 0 {
            let copied = u64::try_from(rc).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "negative copy_file_range count")
            })?;
            pos = pos.saturating_add(copied);
            continue;
        }
        if rc == 0 {
            return pread_pwrite_range(src, dst, pos, end);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            err.raw_os_error(),
            Some(libc::EXDEV | libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
        ) {
            return pread_pwrite_range(src, dst, pos, end);
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn pread_pwrite_range(src: &File, dst: &File, start: u64, end: u64) -> io::Result<()> {
    let mut buf = vec![0u8; SPARSE_FALLBACK_BUFFER_BYTES];
    let mut pos = start;
    while pos < end {
        let to_read = usize::try_from(end - pos)
            .unwrap_or(buf.len())
            .min(buf.len());
        let read = src.read_at(&mut buf[..to_read], pos)?;
        if read == 0 {
            break;
        }
        dst.write_all_at(&buf[..read], pos)?;
        pos = pos.saturating_add(u64::try_from(read).unwrap_or(0));
    }
    Ok(())
}

/// Returns `true` when `disk_path` can be safely attached to Cloud Hypervisor
/// with `direct=on,sparse=on`:
///
/// - Raw block devices (`/dev/...` or `S_IFBLK`), such as `dm-thin` LVs.
/// - Existing regular files whose logical size is non-zero and 4 KiB-aligned
///   ([`DIRECT_IO_ALIGNMENT_BYTES`]) on a filesystem where `open(O_RDONLY |
///   O_DIRECT)` succeeds (e.g. XFS, ext4, btrfs).
///
/// Returns `false` for non-existent paths, unaligned files, and filesystems
/// that do not support `O_DIRECT` (such as `tmpfs`), ensuring Cloud Hypervisor
/// cleanly falls back to buffered I/O without failing to start.
pub fn disk_supports_direct_io(disk_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        match fs::metadata(disk_path) {
            Ok(meta) => {
                if meta.file_type().is_block_device() {
                    return true;
                }
                if !meta.file_type().is_file() {
                    return false;
                }
                let len = meta.len();
                if len == 0 || !len.is_multiple_of(DIRECT_IO_ALIGNMENT_BYTES) {
                    return false;
                }
                let Ok(file) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECT | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(disk_path)
                else {
                    return false;
                };
                !is_in_memory_fs(&file)
            }
            // Non-existent `/dev/<vg>/<lv>` paths (e.g. unit tests constructing
            // args without real LVM devices) are treated as block devices;
            // `/dev/shm` is tmpfs and never a block device.
            Err(_) => disk_path.starts_with("/dev/") && !disk_path.starts_with("/dev/shm"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        disk_path.starts_with("/dev/") && !disk_path.starts_with("/dev/shm")
    }
}

/// Returns `true` when `file` resides on an in-memory filesystem (`tmpfs` or
/// `ramfs`), where `O_DIRECT` is either rejected with `EINVAL` or a kernel
/// no-op that should not enable `direct=on` / `io_uring` in Cloud Hypervisor.
#[cfg(target_os = "linux")]
fn is_in_memory_fs(file: &File) -> bool {
    let mut stat: libc::statfs = unsafe {
        // SAFETY: `libc::statfs` is a C POD struct whose all-zeroes bit pattern
        // is valid and immediately overwritten by `fstatfs` on success.
        std::mem::zeroed()
    };
    // SAFETY: `file` is a live open descriptor and `&mut stat` points to valid
    // writable `libc::statfs` storage.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return true;
    }
    // Linux `RAMFS_MAGIC` from `include/uapi/linux/magic.h` (not exported by `libc`).
    const RAMFS_MAGIC: libc::c_long = 0x8584_58f6;
    // `f_type` and `TMPFS_MAGIC` widths vary across Linux targets (FFI type).
    let fs_type = stat.f_type as libc::c_long;
    fs_type == (libc::TMPFS_MAGIC as libc::c_long) || fs_type == RAMFS_MAGIC
}

/// Buffer size used by the `write_all_at` zero-fill fallback when
/// `FALLOC_FL_PUNCH_HOLE` is unsupported.
const ZERO_FALLBACK_CHUNK_BYTES: usize = 64 * 1024;

/// Deallocate `[offset, offset + len)` on `file` via Linux
/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`, falling back to
/// writing explicit zeros (`write_all_at`) only when the filesystem or device
/// does not support hole-punching (`EOPNOTSUPP` / `ENOSYS` or non-Linux).
///
/// Returns `Ok(true)` when the kernel accepted `FALLOC_FL_PUNCH_HOLE`, or
/// `Ok(false)` when the zero-write fallback was used.
pub fn punch_hole_or_zero(file: &File, offset: u64, len: u64) -> io::Result<bool> {
    if len == 0 {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        let off = libc::off_t::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "hole-punch offset overflow")
        })?;
        let length = libc::off_t::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "hole-punch length overflow")
        })?;
        let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        loop {
            // SAFETY: `file` is a live open descriptor; `fallocate` takes only
            // scalar arguments and dereferences no pointers.
            let rc = unsafe { libc::fallocate(file.as_raw_fd(), mode, off, length) };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
                write_zeros_at(file, offset, len)?;
                return Ok(false);
            }
            return Err(err);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        write_zeros_at(file, offset, len)?;
        Ok(false)
    }
}

fn write_zeros_at(file: &File, offset: u64, len: u64) -> io::Result<()> {
    let zeros = [0u8; ZERO_FALLBACK_CHUNK_BYTES];
    let mut pos = offset;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "zero-write offset overflow"))?;
    while pos < end {
        let chunk = usize::try_from(end - pos)
            .unwrap_or(ZERO_FALLBACK_CHUNK_BYTES)
            .min(ZERO_FALLBACK_CHUNK_BYTES);
        file.write_all_at(&zeros[..chunk], pos)?;
        pos = pos.saturating_add(u64::try_from(chunk).unwrap_or(0));
    }
    Ok(())
}

/// Coalesces contiguous zero ranges before issuing a single
/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` syscall.
#[derive(Debug, Default)]
pub struct HolePunchCoalescer {
    pending: Option<(u64, u64)>,
}

impl HolePunchCoalescer {
    /// Queue `[offset, offset + len)`. If this range is not contiguous with the
    /// currently buffered range, returns the previous `(offset, len)` range to
    /// flush before buffering the new one.
    pub fn push(&mut self, offset: u64, len: u64) -> Option<(u64, u64)> {
        if len == 0 {
            return None;
        }
        if let Some((start, cur_len)) = self.pending {
            if start.checked_add(cur_len) == Some(offset)
                && let Some(merged_len) = cur_len.checked_add(len)
            {
                self.pending = Some((start, merged_len));
                return None;
            }
            self.pending = Some((offset, len));
            return Some((start, cur_len));
        }
        self.pending = Some((offset, len));
        None
    }

    /// Take the currently buffered `(offset, len)` range, if any.
    pub fn take(&mut self) -> Option<(u64, u64)> {
        self.pending.take()
    }

    /// Flush any buffered range directly to `file` via [`punch_hole_or_zero`].
    pub fn flush_to(&mut self, file: &File) -> io::Result<Option<bool>> {
        match self.pending.take() {
            Some((offset, len)) => punch_hole_or_zero(file, offset, len).map(Some),
            None => Ok(None),
        }
    }
}

/// Returns Cloud Hypervisor `--disk` direct-I/O option prefix for `disk_path`.
pub fn cloud_hypervisor_disk_direct_opts(disk_path: &Path) -> &'static str {
    if disk_supports_direct_io(disk_path) {
        CLOUD_HYPERVISOR_DIRECT_DISK_OPTS
    } else {
        ""
    }
}

#[cfg(test)]
#[path = "disk_io_tests.rs"]
mod tests;
