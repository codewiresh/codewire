//! Guest-side discovery, first-use ext4 formatting, and mounting for persistent
//! `virtio-blk` volumes (`CWVOL0..CWVOL3`).

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};

use anyhow::{Context as _, Result, bail, ensure};

use super::{
    CW_RUNTIME_DISK_SERIAL, DEV_PATH, DISK_DISCOVERY_TIMEOUT, DOCKER_DISK_SERIAL, ROOT_DISK_SERIAL,
    SEED_DISK_SERIAL, STATE_DISK_SERIAL, SYS_BLOCK_PATH, create_dir, lchown, mount_fs,
    validate_block_device, wait_for_disk_by_serial,
};
use crate::confidential::mkfs_ext4::format_ext4;
use crate::image_disk::IMAGE_DISK_SERIAL;
use crate::volumes::{
    HostedVolumeMount, ensure_symlink_free_mount_target, is_valid_volume_serial,
    validate_volume_mount_path, validate_volume_mounts,
};

const HOSTED_VOLUMES_ROOT: &str = "/run/codewire/volumes";
const EXT4_SUPERBLOCK_MAGIC_OFFSET: usize = 0x438;
const EXT4_SUPER_MAGIC: [u8; 2] = [0x53, 0xEF]; // 0xEF53 little-endian
const PROBE_BYTES: usize = 2048;

/// Linux `BLKGETSIZE64` ioctl (`_IOR(0x12, 114, size_t)`).
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;
/// Linux `BLKFLSBUF` ioctl (`_IO(0x12, 97)`) to flush block device buffers.
const BLKFLSBUF: libc::Ioctl = 0x0000_1261u32 as libc::Ioctl;
/// Linux `open_tree(2)` flags for cloning an existing mount into a detached fd.
const OPEN_TREE_CLONE: libc::c_uint = 1;
const OPEN_TREE_CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
/// Linux `move_mount(2)` flag: source is an empty path relative to `from_dfd`.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;
/// Linux `mount_setattr(2)` attribute flags (`<linux/mount.h>`).
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
const MOUNT_ATTR__ATIME: u64 = 0x0000_0070;
const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn volume_mount_flags(read_only: bool) -> libc::c_ulong {
    let mut flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME;
    if read_only {
        flags |= libc::MS_RDONLY;
    }
    flags
}

fn build_volume_mount_attr(read_only: bool) -> MountAttr {
    let mut attr_set =
        MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOATIME | MOUNT_ATTR_NODIRATIME;
    if read_only {
        attr_set |= MOUNT_ATTR_RDONLY;
    }
    MountAttr {
        attr_set,
        // Setting `MOUNT_ATTR_NOATIME` requires clearing `MOUNT_ATTR__ATIME`
        // per `mount_setattr(2)` so the kernel replaces the atime mode cleanly.
        attr_clr: MOUNT_ATTR__ATIME,
        propagation: 0,
        userns_fd: 0,
    }
}

fn validate_hosted_volume_source_path(source_path: &str) -> Result<()> {
    let prefix = format!("{HOSTED_VOLUMES_ROOT}/");
    let serial = source_path.strip_prefix(&prefix).ok_or_else(|| {
        anyhow::anyhow!("volume source {source_path:?} must live under {HOSTED_VOLUMES_ROOT}/")
    })?;
    ensure!(
        is_valid_volume_serial(serial),
        "volume source {source_path:?} does not name a valid volume serial"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MountedVolume {
    pub(super) serial: String,
    pub(super) device_path: PathBuf,
    pub(super) source_path: String,
    pub(super) mount_path: String,
    pub(super) read_only: bool,
    pub(super) container_mounted: bool,
}

static MOUNTED_VOLUMES: OnceLock<Mutex<Vec<MountedVolume>>> = OnceLock::new();

fn mounted_volumes_lock() -> std::sync::MutexGuard<'static, Vec<MountedVolume>> {
    MOUNTED_VOLUMES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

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
        let flags = volume_mount_flags(spec.read_only);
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
            let _ = sync_filesystem_path(target_path);
        }

        mounted.push(MountedVolume {
            serial: spec.serial.clone(),
            device_path: device,
            source_path: target,
            mount_path: spec.mount_path.clone(),
            read_only: spec.read_only,
            container_mounted: false,
        });
    }

    *mounted_volumes_lock() = mounted;
    Ok(())
}

/// Discovers, validates, formats-on-first-use, and hotplug-mounts persistent
/// volumes into an already-running workspace container's mount namespace.
/// Rolls back any partially mounted volumes in the batch on error (fail-closed).
pub(super) fn hotplug_attach_volumes(
    mounts: &[HostedVolumeMount],
    uid: u32,
    gid: u32,
) -> Result<()> {
    ensure!(
        !mounts.is_empty(),
        "hotplug attach requires at least one volume"
    );
    validate_volume_mounts(mounts).context("validate hotplug persistent volume mounts")?;
    let init_pid = super::shutdown::container_init_pid()
        .context("workspace container init PID not available for hotplug volume mount")?;
    create_dir(Path::new(HOSTED_VOLUMES_ROOT), 0o700)?;

    let mut seen_devices = system_disk_paths();
    {
        let existing = mounted_volumes_lock();
        for vol in existing.iter() {
            ensure!(
                !mounts
                    .iter()
                    .any(|req| req.serial == vol.serial || req.mount_path == vol.mount_path),
                "hotplug volume collides with already-mounted volume {}",
                vol.serial
            );
            seen_devices.push(vol.device_path.clone());
        }
    }

    let mut newly_mounted = Vec::with_capacity(mounts.len());
    for spec in mounts {
        let step = (|| -> Result<MountedVolume> {
            let device = wait_for_disk_by_serial(
                Path::new(SYS_BLOCK_PATH),
                Path::new(DEV_PATH),
                &spec.serial,
                DISK_DISCOVERY_TIMEOUT,
            )
            .with_context(|| format!("discover hotplugged volume disk {}", spec.serial))?;
            ensure!(
                !seen_devices.contains(&device),
                "hotplugged volume disk {} ({}) collides with another guest disk",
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
            let flags = volume_mount_flags(spec.read_only);
            let device_str = device
                .to_str()
                .context("volume block device path is not UTF-8")?;
            mount_fs(device_str, &target, "ext4", flags, "")
                .with_context(|| format!("mount persistent volume {} at {target}", spec.serial))?;

            if freshly_formatted {
                let target_path = Path::new(&target);
                lchown(target_path, uid, gid).with_context(|| {
                    format!("chown freshly formatted volume {} root", spec.serial)
                })?;
                fs::set_permissions(target_path, fs::Permissions::from_mode(0o755)).with_context(
                    || format!("chmod freshly formatted volume {} root", spec.serial),
                )?;
                let _ = sync_filesystem_path(target_path);
            }

            if let Err(err) =
                invoke_mount_volume_in_ns(init_pid, &target, &spec.mount_path, spec.read_only)
            {
                let _ = umount_path(&target);
                return Err(err);
            }

            Ok(MountedVolume {
                serial: spec.serial.clone(),
                device_path: device,
                source_path: target,
                mount_path: spec.mount_path.clone(),
                read_only: spec.read_only,
                container_mounted: true,
            })
        })();

        match step {
            Ok(vol) => newly_mounted.push(vol),
            Err(err) => {
                for vol in newly_mounted.into_iter().rev() {
                    let _ = invoke_unmount_volume_in_ns(init_pid, &vol.mount_path);
                    let _ = umount_path(&vol.source_path);
                }
                return Err(err);
            }
        }
    }

    mounted_volumes_lock().extend(newly_mounted);
    Ok(())
}

/// Syncs and cleanly unmounts the requested persistent volumes (or all mounted
/// volumes when `serials` is empty) from both the workspace container's mount
/// namespace and `/run/codewire/volumes/<serial>`.
pub(super) fn hotplug_detach_volumes(serials: &[String]) -> Result<()> {
    for serial in serials {
        ensure!(
            is_valid_volume_serial(serial),
            "invalid volume serial {serial:?}"
        );
    }

    let targets: Vec<MountedVolume> = {
        let mut mounted = mounted_volumes_lock();
        if serials.is_empty() {
            std::mem::take(&mut *mounted)
        } else {
            let mut removed = Vec::new();
            mounted.retain(|vol| {
                if serials.iter().any(|s| s == &vol.serial) {
                    removed.push(vol.clone());
                    false
                } else {
                    true
                }
            });
            removed
        }
    };

    if targets.is_empty() {
        return Ok(());
    }

    // Flush only each mounted persistent volume via `syncfs(2)` rather than
    // global `sync(2)`, so volume teardown never stalls behind unrelated
    // `/state` `resize2fs` or Docker background writeback, then unmount both
    // container and host mountpoints and flush the underlying virtio-blk device.
    let init_pid = super::shutdown::container_init_pid();
    for vol in targets.into_iter().rev() {
        let mount_fd = open_directory_fd(Path::new(&vol.source_path)).ok();
        if let Some(ref fd) = mount_fd {
            let _ = syncfs_fd(fd);
        }
        if let Some(pid) = init_pid {
            let _ = invoke_unmount_volume_in_ns(pid, &vol.mount_path);
        }
        if let Some(fd) = mount_fd {
            let _ = syncfs_fd(&fd);
            drop(fd);
        }
        let _ = umount_path(&vol.source_path);
        let _ = flush_block_device(&vol.device_path);
    }
    Ok(())
}

fn open_directory_fd(path: &Path) -> Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open mounted volume dir {} for syncfs", path.display()))?;
    Ok(OwnedFd::from(file))
}

fn syncfs_fd(fd: &OwnedFd) -> Result<()> {
    // SAFETY: `fd` is a valid open file descriptor for a mounted filesystem.
    if unsafe { libc::syncfs(fd.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("syncfs on persistent volume");
    }
    Ok(())
}

fn sync_filesystem_path(path: &Path) -> Result<()> {
    let fd = open_directory_fd(path)?;
    syncfs_fd(&fd)
}

fn flush_block_device(device_path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .open(device_path)
        .with_context(|| {
            format!(
                "open volume block device {} for flush",
                device_path.display()
            )
        })?;
    // SAFETY: `BLKFLSBUF` takes no pointer argument and flushes kernel block
    // buffers on a valid open block device descriptor.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let _ = file.sync_all();
        return Err(err).with_context(|| format!("BLKFLSBUF on {}", device_path.display()));
    }
    file.sync_all()
        .with_context(|| format!("fsync volume block device {}", device_path.display()))?;
    Ok(())
}

fn invoke_mount_volume_in_ns(
    init_pid: i32,
    source_path: &str,
    mount_path: &str,
    read_only: bool,
) -> Result<()> {
    let mode = if read_only { "ro" } else { "rw" };
    let status = Command::new("/proc/self/exe")
        .args([
            "mount-volume-in-ns",
            &init_pid.to_string(),
            source_path,
            mount_path,
            mode,
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .context("spawn mount-volume-in-ns helper")?;
    ensure!(
        status.success(),
        "mount-volume-in-ns failed for {mount_path} ({status})"
    );
    Ok(())
}

fn invoke_unmount_volume_in_ns(init_pid: i32, mount_path: &str) -> Result<()> {
    let status = Command::new("/proc/self/exe")
        .args(["unmount-volume-in-ns", &init_pid.to_string(), mount_path])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .context("spawn unmount-volume-in-ns helper")?;
    ensure!(
        status.success(),
        "unmount-volume-in-ns failed for {mount_path} ({status})"
    );
    Ok(())
}

fn umount_path(path: &str) -> Result<()> {
    let target = CString::new(path).context("mount target contains NUL")?;
    // SAFETY: `target` is a valid NUL-terminated C string.
    let rc = unsafe { libc::umount2(target.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINVAL) || err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(());
    }
    // If a lingering process holds an open fd during teardown, remount
    // read-only and syncfs first so ext4 commits a clean journal/superblock
    // before detaching the mountpoint.
    // SAFETY: `target` is a valid NUL-terminated C string; `MS_REMOUNT | MS_RDONLY`
    // accepts NULL source, fstype, and data pointers on Linux.
    let _ = unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    let _ = sync_filesystem_path(Path::new(path));
    // SAFETY: `target` is a valid NUL-terminated C string.
    let rc_detach = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
    if rc_detach == 0 {
        return Ok(());
    }
    Err(std::io::Error::last_os_error()).with_context(|| format!("umount2({path})"))
}

fn enter_mount_namespace(init_pid: i32) -> Result<()> {
    ensure!(init_pid > 1, "container init PID must be > 1");
    let ns_path = format!("/proc/{init_pid}/ns/mnt");
    let ns_file = fs::File::open(&ns_path)
        .with_context(|| format!("open container mount namespace {ns_path}"))?;
    // SAFETY: This helper runs in a dedicated single-threaded child process;
    // `ns_file` is an open nsfs descriptor for the target mount namespace.
    if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setns(CLONE_NEWNS) for {ns_path}"));
    }
    Ok(())
}

fn open_detached_mount_tree(source_path: &str) -> Result<OwnedFd> {
    let c_source = CString::new(source_path).context("volume source path contains NUL")?;
    // SAFETY: `c_source` is a valid NUL-terminated path; `SYS_open_tree`
    // returns a new detached mount fd on success or -1 with errno set.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c_source.as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open_tree(OPEN_TREE_CLONE) on {source_path}"));
    }
    // SAFETY: `fd` is a freshly returned, non-negative owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn apply_volume_mount_attrs(tree_fd: &OwnedFd, read_only: bool) -> Result<()> {
    let attr = build_volume_mount_attr(read_only);
    let empty = CString::new("").expect("empty CString");
    // SAFETY: `tree_fd` is a valid detached mount fd, `empty` is NUL-terminated,
    // and `attr` is a properly aligned `MountAttr` struct matching `MOUNT_ATTR_SIZE_VER0`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_EMPTY_PATH,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("mount_setattr on detached volume mount");
    }
    Ok(())
}

fn move_detached_mount_tree(tree_fd: &OwnedFd, mount_path: &str) -> Result<()> {
    let empty = CString::new("").expect("empty CString");
    let c_target = CString::new(mount_path).context("mount target contains NUL")?;
    // SAFETY: `tree_fd` is a valid detached mount fd and both C strings are
    // valid NUL-terminated pointers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree_fd.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_FDCWD,
            c_target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("move_mount onto container {mount_path}"));
    }
    Ok(())
}

/// Single-threaded child helper entrypoint: clones the already-mounted volume
/// under `/run/codewire/volumes/<serial>` into a detached mount fd via
/// `open_tree(OPEN_TREE_CLONE)`, enters the workspace container's mount
/// namespace, verifies `mount_path` is safe and symlink-free, and attaches the
/// mount with `move_mount` so no `/dev/vd*` block devices are needed inside the
/// container's private `/dev`.
pub fn run_mount_volume_in_ns(
    init_pid: i32,
    source_path: &str,
    mount_path: &str,
    read_only: bool,
) -> Result<()> {
    validate_volume_mount_path(mount_path).context("validate container volume mount path")?;
    validate_hosted_volume_source_path(source_path)
        .context("validate hosted volume source path")?;
    let meta = fs::symlink_metadata(source_path)
        .with_context(|| format!("stat hosted volume source {source_path}"))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
        "hosted volume source {source_path} must be a real directory"
    );

    let tree_fd = open_detached_mount_tree(source_path)?;
    apply_volume_mount_attrs(&tree_fd, read_only)?;
    enter_mount_namespace(init_pid)?;
    ensure_symlink_free_mount_target(Path::new("/"), mount_path)
        .context("prepare symlink-free container mount target")?;
    move_detached_mount_tree(&tree_fd, mount_path)?;
    Ok(())
}

/// Single-threaded child helper entrypoint: enters the workspace container's
/// mount namespace and cleanly unmounts `mount_path`.
pub fn run_unmount_volume_in_ns(init_pid: i32, mount_path: &str) -> Result<()> {
    validate_volume_mount_path(mount_path).context("validate container volume unmount path")?;
    enter_mount_namespace(init_pid)?;
    umount_path(mount_path)
}

/// OCI container bind-mount specifications for all mounted persistent volumes.
pub(super) fn container_mounts() -> Vec<serde_json::Value> {
    let mounted = mounted_volumes_lock();
    render_container_mounts(&mounted)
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
                "options": ["rbind", access, "nosuid", "nodev", "noatime", "nodiratime"]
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
                serial: "CWVOL0".into(),
                device_path: PathBuf::from("/dev/vde"),
                source_path: "/run/codewire/volumes/CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
                container_mounted: false,
            },
            MountedVolume {
                serial: "CWVOL1".into(),
                device_path: PathBuf::from("/dev/vdf"),
                source_path: "/run/codewire/volumes/CWVOL1".into(),
                mount_path: "/mnt/shared".into(),
                read_only: true,
                container_mounted: false,
            },
        ]);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0]["destination"], "/mnt/data");
        assert_eq!(mounts[0]["source"], "/run/codewire/volumes/CWVOL0");
        assert_eq!(
            mounts[0]["options"],
            serde_json::json!(["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"])
        );
        assert_eq!(mounts[1]["destination"], "/mnt/shared");
        assert_eq!(
            mounts[1]["options"],
            serde_json::json!(["rbind", "ro", "nosuid", "nodev", "noatime", "nodiratime"])
        );
    }

    #[test]
    fn validates_hosted_volume_source_paths_strictly() {
        for serial in ["CWVOL0", "CWVOL1", "CWVOL2", "CWVOL3"] {
            let valid = format!("{HOSTED_VOLUMES_ROOT}/{serial}");
            validate_hosted_volume_source_path(&valid)
                .unwrap_or_else(|err| panic!("expected {valid} to be valid: {err}"));
        }
        for bad in [
            "/dev/vde",
            "/run/codewire/volumes",
            "/run/codewire/volumes/",
            "/run/codewire/volumes/CWVOL4",
            "/run/codewire/volumes/CWVOL0/",
            "/run/codewire/volumes/CWVOL0/sub",
            "/run/codewire/volumes/../etc",
            "/etc/passwd",
            "",
        ] {
            assert!(
                validate_hosted_volume_source_path(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn volume_mount_attrs_and_flags_enforce_nosuid_nodev_noatime_nodiratime_and_rdonly() {
        let rw_flags = volume_mount_flags(false);
        assert_eq!(
            rw_flags,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME | libc::MS_NODIRATIME
        );
        let ro_flags = volume_mount_flags(true);
        assert_eq!(
            ro_flags,
            libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOATIME
                | libc::MS_NODIRATIME
                | libc::MS_RDONLY
        );

        let rw = build_volume_mount_attr(false);
        assert_eq!(
            rw.attr_set,
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOATIME | MOUNT_ATTR_NODIRATIME
        );
        assert_eq!(rw.attr_clr, MOUNT_ATTR__ATIME);
        assert_eq!(rw.propagation, 0);
        assert_eq!(rw.userns_fd, 0);

        let ro = build_volume_mount_attr(true);
        assert_eq!(
            ro.attr_set,
            MOUNT_ATTR_NOSUID
                | MOUNT_ATTR_NODEV
                | MOUNT_ATTR_NOATIME
                | MOUNT_ATTR_NODIRATIME
                | MOUNT_ATTR_RDONLY
        );
        assert_eq!(ro.attr_clr, MOUNT_ATTR__ATIME);
    }

    #[test]
    fn sync_filesystem_path_succeeds_on_real_directory_and_rejects_missing_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        sync_filesystem_path(dir.path()).expect("syncfs on real directory should succeed");
        assert!(
            sync_filesystem_path(&dir.path().join("does-not-exist")).is_err(),
            "syncfs on missing path must fail"
        );
    }
}
