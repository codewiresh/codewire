//! Fd-based filesystem confinement, `O_NOFOLLOW` / `fchown` / `fchmod`
//! primitives, Unix socket `SO_PEERCRED` verification, `/proc/<pid>` UID
//! checks, and ephemeral helper cgroup teardown for `cw-metal-worker` (#8408).
//!
//! Because `cw-metal-worker` runs as `uid=0` with `CAP_DAC_OVERRIDE` and
//! `CAP_CHOWN` while VMM children and helper supervisors run as per-VM
//! unprivileged UIDs (`200000+`), every host-side operation inside a
//! UID-writable directory MUST avoid path-based symlink following (`chown(2)`,
//! `fs::write`, `fs::copy`, `UnixStream::connect` without confinement).

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
#[cfg(any(feature = "hosted-guest", test))]
use std::io::Read as _;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
#[cfg(any(feature = "hosted-guest", test))]
use std::time::{Duration, Instant};

use tokio::net::UnixStream;

use crate::error::WorkerError;

/// Returns `true` when the current process runs as effective root (`euid == 0`).
pub(crate) fn is_effective_root() -> bool {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Returns the current effective UID.
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is a valid writable `libc::stat` buffer for `fstat(2)`.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn is_regular_file(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn is_directory(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

/// Open a real directory without following symlinks (`O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`).
pub(crate) fn open_dir_no_follow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path; no mode is needed
    // without `O_CREAT`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this scope.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open a regular file without following a trailing symlink, verifying via
/// `fstat` that the opened descriptor is a regular file with `nlink == 1`.
pub(crate) fn open_regular_no_follow(
    path: &Path,
    flags: libc::c_int,
    require_single_link: bool,
) -> io::Result<File> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this `File`.
    let file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())?;
    if !is_regular_file(&st) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    if require_single_link && st.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing hardlinked file {} (nlink={})",
                path.display(),
                st.st_nlink
            ),
        ));
    }
    Ok(file)
}

/// Returns `true` when `path` is an immutable, sealed, shared read-only
/// regular file (`0o444`, no write/exec/special bits, owned by root when
/// running as effective root) opened strictly with `O_NOFOLLOW | O_NONBLOCK`.
///
/// Used to admit zero-copy hardlinking of shared RO backing files (`image.raw`,
/// `memory-ranges`, `.erofs` layers) and to ensure per-VM recursive `chown`
/// passes never transfer ownership of a shared root-owned inode to a tenant UID.
pub(crate) fn is_sealed_shared_ro_file_no_follow(path: &Path) -> bool {
    let Ok(c_path) = path_to_cstring(path) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; no mode is needed
    // without `O_CREAT`. `O_NONBLOCK` prevents blocking on a hostile FIFO.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this scope.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let Ok(st) = fstat_fd(owned.as_raw_fd()) else {
        return false;
    };
    let owner_ok = if is_effective_root() {
        st.st_uid == 0
    } else {
        st.st_uid == 0 || st.st_uid == current_euid()
    };
    is_regular_file(&st) && owner_ok && (st.st_mode & 0o7777) == 0o444
}

/// Create or open a regular file for writing without following symlinks,
/// verifying `S_ISREG` and `nlink == 1`, and setting `mode` via `fchmod`.
pub(crate) fn open_create_regular_no_follow(
    path: &Path,
    mode: u32,
    truncate: bool,
) -> io::Result<File> {
    let mut flags = libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if truncate {
        flags |= libc::O_TRUNC;
    }
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path and `mode` is passed for `O_CREAT`.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this `File`.
    let file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())?;
    if !is_regular_file(&st) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    if st.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing hardlinked file {} (nlink={})",
                path.display(),
                st.st_nlink
            ),
        ));
    }
    fchmod_fd(file.as_raw_fd(), mode)?;
    Ok(file)
}

/// Read a regular file to a UTF-8 `String` without following symlinks and
/// refusing hardlinks (`nlink != 1`).
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn read_regular_to_string_no_follow(path: &Path) -> io::Result<String> {
    let mut file = open_regular_no_follow(path, libc::O_RDONLY, true)?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)?;
    Ok(buf)
}

/// Copy a regular file fd-to-fd without following symlinks at either source or
/// destination, creating the destination with `O_CREAT | O_EXCL | O_NOFOLLOW`.
/// Uses O(1) CoW `ioctl(FICLONE)` reflink when supported, falling back to an
/// extent-preserving sparse copy on non-reflink filesystems.
pub(crate) fn copy_regular_no_follow(src: &Path, dst: &Path, dst_mode: u32) -> io::Result<u64> {
    let src_file = open_regular_no_follow(src, libc::O_RDONLY, true)?;
    let c_dst = path_to_cstring(dst)?;
    // SAFETY: `c_dst` is a valid NUL-terminated path and `dst_mode` is passed for `O_CREAT`.
    let dst_fd = unsafe {
        libc::open(
            c_dst.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            dst_mode as libc::c_uint,
        )
    };
    if dst_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dst_fd` is a newly opened descriptor owned exclusively by this `File`.
    let dst_file = unsafe { File::from_raw_fd(dst_fd) };
    let result = (|| {
        fchmod_fd(dst_file.as_raw_fd(), dst_mode)?;
        let (len, _) = crate::disk_io::clone_fd_reflink_or_sparse(&src_file, &dst_file)?;
        Ok(len)
    })();
    if result.is_err() {
        drop(dst_file);
        let _ = std::fs::remove_file(dst); // best-effort cleanup of partial clone
    }
    result
}

/// `fchown(fd, uid, gid)` when running as effective root (`euid == 0`).
pub(crate) fn fchown_if_root(fd: RawFd, uid: u32, gid: u32) -> io::Result<()> {
    if is_effective_root() {
        // SAFETY: `fchown` operates on an already-opened descriptor and integer IDs.
        if unsafe { libc::fchown(fd, uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `fchmod(fd, mode)` on an already-opened descriptor.
pub(crate) fn fchmod_fd(fd: RawFd, mode: u32) -> io::Result<()> {
    // SAFETY: `fchmod` operates on an already-opened descriptor and integer mode.
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically rename `src` to `dst` without overwriting an existing `dst`
/// (`renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)`).
///
/// Fails with `ErrorKind::AlreadyExists` if `dst` already exists, never
/// clobbering a live read-only cache blob. Safe under
/// `fs.protected_hardlinks=1` without `CAP_FOWNER` because it does not create
/// a second directory link to an existing inode.
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = path_to_cstring(src)?;
    let c_dst = path_to_cstring(dst)?;
    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths and
    // `SYS_renameat2` with `AT_FDCWD` and `RENAME_NOREPLACE` takes 5 integer/pointer args.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open (or create) `lock_path` without following symlinks and acquire an
/// exclusive BSD `flock(2)` lock on its open file description.
///
/// Serializes cross-instance and cross-process critical sections on a shared
/// cache directory; the lock releases automatically when the returned `File`
/// is dropped.
pub(crate) fn acquire_exclusive_flock(lock_path: &Path) -> io::Result<File> {
    let file = open_create_regular_no_follow(lock_path, 0o600, false)?;
    loop {
        // SAFETY: `file` is a valid open descriptor and `LOCK_EX` is a valid flock op.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Open (or create when writable) `lock_path` without following symlinks and
/// acquire a shared BSD `flock(2)` lock (`LOCK_SH`) on its open file
/// description.
///
/// Returns `Ok(None)` when the lock file or its parent directory does not yet
/// exist on a read-only or uninitialized path so cold misses do not create
/// stray files.
pub(crate) fn acquire_shared_flock(lock_path: &Path) -> io::Result<Option<File>> {
    let file = match open_create_regular_no_follow(lock_path, 0o600, false) {
        Ok(file) => file,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) || err.raw_os_error() == Some(libc::EROFS) =>
        {
            match open_regular_no_follow(lock_path, libc::O_RDONLY, true) {
                Ok(file) => file,
                Err(open_err) if open_err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(open_err) => return Err(open_err),
            }
        }
        Err(err) => return Err(err),
    };
    loop {
        // SAFETY: `file` is a valid open descriptor and `LOCK_SH` is a valid flock op.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
        if rc == 0 {
            return Ok(Some(file));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Change ownership of a freshly staged regular-file hard link (`staged_path`)
/// without following symlinks, verifying via `fstat` on pinned `O_NOFOLLOW`
/// descriptors that both `canonical_path` and `staged_path` are regular files
/// sharing the exact same `(st_dev, st_ino)` inode with `st_nlink == 2`.
///
/// Used after `chown(0, 0)` + `hard_link(canonical, staged)` so `hard_link(2)`
/// succeeds under `fs.protected_hardlinks=1` without `CAP_FOWNER`, and inode
/// ownership is then transferred to `(uid, gid)` on the pinned descriptor.
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn chown_no_follow_staged_hardlink_if_root(
    canonical_path: &Path,
    staged_path: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let canonical = open_regular_no_follow(canonical_path, libc::O_RDONLY, false)?;
    let staged = open_regular_no_follow(staged_path, libc::O_RDONLY, false)?;
    let canonical_st = fstat_fd(canonical.as_raw_fd())?;
    let staged_st = fstat_fd(staged.as_raw_fd())?;
    if canonical_st.st_dev != staged_st.st_dev || canonical_st.st_ino != staged_st.st_ino {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "staged volume {} does not share inode with canonical {}",
                staged_path.display(),
                canonical_path.display()
            ),
        ));
    }
    if staged_st.st_nlink != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing staged volume {} with unexpected nlink={} (expected 2)",
                staged_path.display(),
                staged_st.st_nlink
            ),
        ));
    }
    fchown_if_root(staged.as_raw_fd(), uid, gid)
}

/// Change ownership of a regular file, directory, or Unix domain socket without
/// following symlinks (never calling path-based `chown(2)`).
pub(crate) fn chown_no_follow_if_root(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(file_name) = path.file_name() else {
        // Root path `/` or similar without a basename: pin directly with O_NOFOLLOW.
        let fd = open_dir_no_follow(path)?;
        return fchown_if_root(fd.as_raw_fd(), uid, gid);
    };
    let parent_fd = open_dir_no_follow(parent)?;
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;

    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `parent_fd` is a valid open dirfd, `c_name` is NUL-terminated,
    // and `st` is writable. `AT_SYMLINK_NOFOLLOW` prevents following symlinks.
    if unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    let ftype = st.st_mode & libc::S_IFMT;
    match ftype {
        libc::S_IFREG => {
            if st.st_nlink != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing hardlinked file {} (nlink={})",
                        path.display(),
                        st.st_nlink
                    ),
                ));
            }
            if is_effective_root() {
                // SAFETY: `parent_fd` is an open dirfd and `c_name` is a basename.
                let fd = unsafe {
                    libc::openat(
                        parent_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is a newly opened descriptor owned by this scope.
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let pinned = fstat_fd(owned.as_raw_fd())?;
                if !is_regular_file(&pinned) || pinned.st_nlink != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-regular or hardlinked {}", path.display()),
                    ));
                }
                fchown_if_root(owned.as_raw_fd(), uid, gid)?;
            }
            Ok(())
        }
        libc::S_IFDIR => {
            if is_effective_root() {
                // SAFETY: `parent_fd` is an open dirfd and `c_name` is a basename.
                let fd = unsafe {
                    libc::openat(
                        parent_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is a newly opened descriptor owned by this scope.
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                fchown_if_root(owned.as_raw_fd(), uid, gid)?;
            }
            Ok(())
        }
        libc::S_IFSOCK => {
            if is_effective_root() {
                // Unix domain sockets cannot be opened with `openat(O_RDONLY)`
                // (returns ENXIO), so use `fchownat(..., AT_SYMLINK_NOFOLLOW)`
                // relative to the pinned `parent_fd`.
                // SAFETY: `parent_fd` is an open dirfd and `c_name` is a basename.
                if unsafe {
                    libc::fchownat(
                        parent_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        uid,
                        gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or unsupported file type at {}",
                path.display()
            ),
        )),
    }
}

/// Zero-fill and unlink `filename` inside `dir` using `dirfd` + `openat(O_NOFOLLOW)`
/// + `fstat` (`S_ISREG`, `nlink == 1`) + `unlinkat`.
///
/// Refuses to follow a symlink at `dir` or `filename` so a compromised VM UID
/// cannot trick teardown into zero-overwriting an arbitrary host file.
pub(crate) fn wipe_regular_no_follow(dir: &Path, filename: &str) -> io::Result<()> {
    let dir_fd = open_dir_no_follow(dir)?;
    let c_name =
        CString::new(filename).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    // SAFETY: `dir_fd` is an open directory fd and `c_name` is a NUL-terminated basename.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this `File`.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())?;
    if !is_regular_file(&st) || st.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to wipe non-regular or hardlinked credential file {}/{}",
                dir.display(),
                filename
            ),
        ));
    }
    let len = usize::try_from(st.st_size).unwrap_or(64).min(4096);
    if len > 0 {
        let zeros = vec![0_u8; len];
        let _ = file.write_all(&zeros);
        let _ = file.flush();
    }
    drop(file);
    // SAFETY: `dir_fd` is an open directory fd and `c_name` is a NUL-terminated basename.
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Seal a directory tree using pinned file descriptors (`openat(O_NOFOLLOW)` +
/// `fstat` + `fchown` + `fchmod`), rejecting symlinks, hardlinks (`nlink != 1`),
/// non-regular/non-directory entries, and (when `top_level_allowlist` is `Some`)
/// unexpected top-level entries.
///
/// Returns the set of top-level entry names seen and the pinned directory fd
/// so callers can read sealed metadata files (e.g. `record.json`) directly via
/// `openat` on the sealed descriptor.
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn seal_dir_tree_fd(
    dir: &Path,
    target_owner: Option<(u32, u32)>,
    dir_mode: u32,
    file_mode: u32,
    allow_subdirs: bool,
    top_level_allowlist: Option<&[&str]>,
) -> Result<(OwnedFd, BTreeSet<String>), WorkerError> {
    seal_dir_tree_fd_with_shared_ro_files(
        dir,
        target_owner,
        dir_mode,
        file_mode,
        &[],
        allow_subdirs,
        top_level_allowlist,
    )
}

/// Variant of [`seal_dir_tree_fd`] that seals regular files matching
/// `shared_ro_filenames` (e.g. `memory-ranges`) with `0o444` so root-initiated
/// read-only hardlinks remain readable by unprivileged VM UIDs inside a
/// `0o700` parent directory, while sealing all other regular files with
/// `default_file_mode` (e.g. `0o400`).
pub(crate) fn seal_dir_tree_fd_with_shared_ro_files(
    dir: &Path,
    target_owner: Option<(u32, u32)>,
    dir_mode: u32,
    default_file_mode: u32,
    shared_ro_filenames: &[&str],
    allow_subdirs: bool,
    top_level_allowlist: Option<&[&str]>,
) -> Result<(OwnedFd, BTreeSet<String>), WorkerError> {
    let dir_fd = open_dir_no_follow(dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "open staging dir {} without following symlinks: {err}",
            dir.display()
        ))
    })?;
    let seen = seal_dir_fd_recursive(
        dir_fd.as_raw_fd(),
        dir,
        target_owner,
        dir_mode,
        default_file_mode,
        shared_ro_filenames,
        allow_subdirs,
        top_level_allowlist,
    )?;
    if let Some((uid, gid)) = target_owner {
        fchown_if_root(dir_fd.as_raw_fd(), uid, gid).map_err(|err| {
            WorkerError::Vmm(format!("fchown {} to {uid}:{gid}: {err}", dir.display()))
        })?;
    }
    fchmod_fd(dir_fd.as_raw_fd(), dir_mode).map_err(|err| {
        WorkerError::Vmm(format!("fchmod {} to {dir_mode:o}: {err}", dir.display()))
    })?;
    Ok((dir_fd, seen))
}

#[allow(clippy::too_many_arguments)]
fn seal_dir_fd_recursive(
    parent_fd: RawFd,
    parent_path: &Path,
    target_owner: Option<(u32, u32)>,
    dir_mode: u32,
    default_file_mode: u32,
    shared_ro_filenames: &[&str],
    allow_subdirs: bool,
    allowlist: Option<&[&str]>,
) -> Result<BTreeSet<String>, WorkerError> {
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(parent_path)
        .map_err(|err| WorkerError::Vmm(format!("read dir {}: {err}", parent_path.display())))?
    {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!("iterate dir {}: {err}", parent_path.display()))
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(WorkerError::Vmm(format!(
                "unexpected non-UTF8 entry in {}",
                parent_path.display()
            )));
        };
        if let Some(allowed) = allowlist
            && !allowed.contains(&name_str)
        {
            return Err(WorkerError::Vmm(format!(
                "unexpected entry {name_str:?} in {}",
                parent_path.display()
            )));
        }
        let c_name = CString::new(name.as_bytes())
            .map_err(|err| WorkerError::Vmm(format!("invalid entry name {name_str:?}: {err}")))?;
        // SAFETY: `parent_fd` is a valid open directory fd and `c_name` is a
        // NUL-terminated single-component entry name.
        let child_raw = unsafe {
            libc::openat(
                parent_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if child_raw < 0 {
            let err = io::Error::last_os_error();
            return Err(WorkerError::Vmm(format!(
                "refusing entry {}/{name_str} (O_NOFOLLOW openat failed): {err}",
                parent_path.display()
            )));
        }
        // SAFETY: `child_raw` is a newly opened descriptor owned by this scope.
        let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
        let st = fstat_fd(child_fd.as_raw_fd()).map_err(|err| {
            WorkerError::Vmm(format!("fstat {}/{name_str}: {err}", parent_path.display()))
        })?;

        if is_regular_file(&st) {
            if st.st_nlink != 1 {
                return Err(WorkerError::Vmm(format!(
                    "refusing hardlinked entry {}/{name_str} (nlink={})",
                    parent_path.display(),
                    st.st_nlink
                )));
            }
            if let Some((uid, gid)) = target_owner {
                fchown_if_root(child_fd.as_raw_fd(), uid, gid).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "fchown {}/{name_str} to {uid}:{gid}: {err}",
                        parent_path.display()
                    ))
                })?;
            }
            let mode = if shared_ro_filenames.contains(&name_str) {
                0o444
            } else {
                default_file_mode
            };
            fchmod_fd(child_fd.as_raw_fd(), mode).map_err(|err| {
                WorkerError::Vmm(format!(
                    "fchmod {}/{name_str} to {mode:o}: {err}",
                    parent_path.display()
                ))
            })?;
        } else if is_directory(&st) && allow_subdirs {
            let child_path = parent_path.join(name_str);
            seal_dir_fd_recursive(
                child_fd.as_raw_fd(),
                &child_path,
                target_owner,
                dir_mode,
                default_file_mode,
                shared_ro_filenames,
                true,
                None,
            )?;
            if let Some((uid, gid)) = target_owner {
                fchown_if_root(child_fd.as_raw_fd(), uid, gid).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "fchown dir {}/{name_str} to {uid}:{gid}: {err}",
                        parent_path.display()
                    ))
                })?;
            }
            fchmod_fd(child_fd.as_raw_fd(), dir_mode).map_err(|err| {
                WorkerError::Vmm(format!(
                    "fchmod dir {}/{name_str} to {dir_mode:o}: {err}",
                    parent_path.display()
                ))
            })?;
        } else {
            return Err(WorkerError::Vmm(format!(
                "refusing non-regular entry {}/{name_str}",
                parent_path.display()
            )));
        }

        seen.insert(name_str.to_owned());
    }
    Ok(seen)
}

/// Read a regular file relative to an already-pinned directory fd using
/// `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` and verifying `S_ISREG` + `nlink == 1`.
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn read_file_at_no_follow(dir_fd: RawFd, name: &str) -> Result<Vec<u8>, WorkerError> {
    let c_name = CString::new(name)
        .map_err(|err| WorkerError::Vmm(format!("invalid filename {name:?}: {err}")))?;
    // SAFETY: `dir_fd` is an open directory fd and `c_name` is a NUL-terminated basename.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(WorkerError::Vmm(format!(
            "openat {name}: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this `File`.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())
        .map_err(|err| WorkerError::Vmm(format!("fstat {name}: {err}")))?;
    if !is_regular_file(&st) || st.st_nlink != 1 {
        return Err(WorkerError::Vmm(format!(
            "refusing non-regular or hardlinked {name}"
        )));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| WorkerError::Vmm(format!("read {name}: {err}")))?;
    Ok(bytes)
}

/// Verify that `candidate` lies strictly within `root` with zero symlink
/// components between `root` and `candidate` (inclusive of the leaf).
pub(crate) fn verify_path_within_root_no_symlinks(
    root: &Path,
    candidate: &Path,
) -> Result<PathBuf, WorkerError> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|err| WorkerError::Vmm(format!("stat confined root {}: {err}", root.display())))?;
    if !root_meta.file_type().is_dir() {
        return Err(WorkerError::Vmm(format!(
            "confined root {} is not a real directory",
            root.display()
        )));
    }
    let rel = candidate.strip_prefix(root).map_err(|_| {
        WorkerError::Vmm(format!(
            "path {} escapes confined root {}",
            candidate.display(),
            root.display()
        ))
    })?;
    let mut current = root.to_path_buf();
    let mut saw_component = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                saw_component = true;
                current.push(part);
                let meta = fs::symlink_metadata(&current).map_err(|err| {
                    WorkerError::Vmm(format!("stat confined path {}: {err}", current.display()))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(WorkerError::Vmm(format!(
                        "refusing symlink {} inside confined root {}",
                        current.display(),
                        root.display()
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorkerError::Vmm(format!(
                    "refusing traversal component in path {}",
                    candidate.display()
                )));
            }
        }
    }
    if !saw_component {
        return Err(WorkerError::Vmm(format!(
            "confined path {} must name a child beneath {}",
            candidate.display(),
            root.display()
        )));
    }
    Ok(current)
}

/// Verify that the connected Unix domain socket peer's `SO_PEERCRED` UID
/// matches `expected_uid`.
pub(crate) fn verify_unix_stream_peer_uid(
    stream: &UnixStream,
    expected_uid: u32,
) -> Result<(), WorkerError> {
    let cred = stream
        .peer_cred()
        .map_err(|err| WorkerError::Vmm(format!("read SO_PEERCRED on Unix socket: {err}")))?;
    if cred.uid() != expected_uid {
        return Err(WorkerError::Vmm(format!(
            "Unix socket peer UID mismatch: expected {expected_uid}, got {}",
            cred.uid()
        )));
    }
    Ok(())
}

pub(crate) fn retry_on_eintr<F>(mut op: F) -> io::Result<usize>
where
    F: FnMut() -> io::Result<usize>,
{
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Non-blocking `recv(MSG_PEEK | MSG_DONTWAIT)` on a connected Unix stream
/// without consuming unread bytes from the kernel socket buffer.
pub(crate) fn peek_unix_stream_nonblocking(
    stream: &UnixStream,
    buf: &mut [u8],
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    retry_on_eintr(|| {
        // SAFETY: `stream.as_raw_fd()` is a live socket descriptor and `buf` is a
        // valid writable byte slice of length `buf.len()`.
        let rc = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        usize::try_from(rc).map_err(|_| io::Error::other("negative recv length"))
    })
}

/// Parse the `Uid:` line (`real effective saved fs`) from `/proc/<pid>/status`.
pub(crate) fn parse_proc_status_uids(status: &str) -> Option<[u32; 4]> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let real = parts.next()?.parse().ok()?;
            let eff = parts.next()?.parse().ok()?;
            let saved = parts.next()?.parse().ok()?;
            let fs_uid = parts.next()?.parse().ok()?;
            return Some([real, eff, saved, fs_uid]);
        }
    }
    None
}

/// Verify that `/proc/<pid>/status` reports real, effective, saved, and
/// filesystem UIDs all equal to `expected_uid`.
pub(crate) fn verify_pid_uid(pid: u32, expected_uid: u32) -> Result<(), WorkerError> {
    let status_path = format!("/proc/{pid}/status");
    let raw = fs::read_to_string(&status_path)
        .map_err(|err| WorkerError::Vmm(format!("read {status_path}: {err}")))?;
    let uids = parse_proc_status_uids(&raw)
        .ok_or_else(|| WorkerError::Vmm(format!("missing Uid line in {status_path}")))?;
    if uids.iter().any(|&uid| uid != expected_uid) {
        return Err(WorkerError::Vmm(format!(
            "process {pid} UID mismatch: expected all {expected_uid}, got {uids:?}"
        )));
    }
    Ok(())
}

/// Ephemeral cgroup v2 leaf used to contain short-lived helper supervisors
/// (`pull_oci_image_into_cache`, `capture_golden_snapshot`) and atomically kill
/// all descendant processes via `cgroup.kill` before sealing staged outputs.
#[cfg(any(feature = "hosted-guest", test))]
#[derive(Debug)]
pub(crate) struct EphemeralHelperCgroup {
    path: PathBuf,
}

#[cfg(any(feature = "hosted-guest", test))]
impl EphemeralHelperCgroup {
    /// Best-effort create a leaf cgroup under `root` and attach `pid`.
    /// Returns `None` if cgroup v2 is unavailable or not writable (e.g.
    /// unprivileged unit tests).
    #[cfg(feature = "hosted-guest")]
    pub(crate) fn try_create_and_attach(root: &Path, name: &str, pid: u32) -> Option<Self> {
        let path = root.join(name);
        fs::create_dir(&path).ok()?;
        if fs::write(path.join("cgroup.procs"), format!("{pid}\n")).is_err() {
            let _ = fs::remove_dir(&path);
            return None;
        }
        Some(Self { path })
    }

    /// Best-effort attach an additional helper PID (e.g. the companion VMM
    /// netns launcher) into this ephemeral cgroup leaf.
    #[cfg(feature = "hosted-guest")]
    pub(crate) fn attach_pid(&self, pid: u32) {
        let _ = fs::write(self.path.join("cgroup.procs"), format!("{pid}\n"));
    }

    /// Trigger `cgroup.kill`, wait until `cgroup.events` reports `populated 0`
    /// (up to `timeout`), and remove the leaf cgroup directory.
    pub(crate) fn kill_and_drain(self, timeout: Duration) {
        let kill_path = self.path.join("cgroup.kill");
        if kill_path.exists() {
            let _ = fs::write(&kill_path, "1\n");
        }
        let events_path = self.path.join("cgroup.events");
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(events) = fs::read_to_string(&events_path)
                && is_cgroup_unpopulated(&events)
            {
                break;
            }
            if !events_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = fs::remove_dir(&self.path);
    }
}

#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn is_cgroup_unpopulated(events: &str) -> bool {
    events.lines().any(|line| line.trim() == "populated 0")
}

/// Resolve the writable cgroup v2 root used for ephemeral helper leaf cgroups,
/// preferring `<CW_METAL_STATE_ROOT>/cgroup` when configured and mounted, then
/// `/var/lib/cw-metal-worker/cgroup`, then `/sys/fs/cgroup/cw-metal-worker.slice`.
#[cfg(feature = "hosted-guest")]
pub(crate) fn helper_cgroup_root() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("CW_METAL_STATE_ROOT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("cgroup");
            if candidate.join("cgroup.controllers").exists() {
                return Some(candidate);
            }
        }
    }
    for candidate in [
        Path::new("/var/lib/cw-metal-worker/cgroup"),
        Path::new("/sys/fs/cgroup/cw-metal-worker.slice"),
    ] {
        if candidate.join("cgroup.controllers").exists() {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
#[path = "fs_guard_tests.rs"]
mod tests;
