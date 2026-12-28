use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, fchmod, mkdirat, openat2, renameat,
    renameat_with, unlinkat,
};

pub use crate::supervisor_metadata::legacy::{FileIdentity, SocketIdentity};

const RESOLVE_PRIVATE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

impl FileIdentity {
    /// The identity these attributes describe, holding nothing.
    pub fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            uid: metadata.uid(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            pin: Default::default(),
        }
    }

    /// The identity of the open `file`, holding its inode while the identity
    /// (or a clone) lives: a file created at the same path afterwards has
    /// another inode number on every local filesystem (#3214).
    fn of_open_file(file: &File, metadata: &Metadata, path: &Path) -> Result<Self, PathError> {
        let held = file.try_clone().map_err(|source| PathError::Io {
            path: path.to_owned(),
            source,
        })?;
        Ok(Self {
            pin: crate::supervisor_metadata::legacy::InodePin::holding(held.into()),
            ..Self::from_metadata(metadata)
        })
    }
}

#[derive(Debug)]
pub struct ConfinedFile {
    file: File,
    identity: FileIdentity,
}

impl ConfinedFile {
    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    pub fn into_file(self) -> File {
        self.file
    }
}

#[derive(Debug)]
pub struct PrivateRoot {
    path: PathBuf,
    directory: File,
}

impl PrivateRoot {
    pub fn create(path: &Path) -> Result<Self, PathError> {
        if !path.is_absolute() {
            return Err(PathError::RootNotAbsolute(path.to_owned()));
        }
        let parent_path = path
            .parent()
            .filter(|parent| *parent != path)
            .ok_or_else(|| PathError::UnsafeCreateParent(path.to_owned()))?;
        let leaf = path
            .file_name()
            .map(Path::new)
            .ok_or_else(|| PathError::UnsafeCreateParent(path.to_owned()))?;
        validate_single_component(leaf)?;
        let parent = Self::open(parent_path)?;
        match mkdirat(parent.directory.as_fd(), leaf, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => {
                parent.open_directory(leaf, 0o700)?;
            }
            Err(source) => {
                return Err(PathError::Openat2 {
                    path: path.to_owned(),
                    source,
                });
            }
        }
        Self::open(path)
    }

    pub fn open(path: &Path) -> Result<Self, PathError> {
        if !path.is_absolute() {
            return Err(PathError::RootNotAbsolute(path.to_owned()));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|source| PathError::Io {
                path: path.to_owned(),
                source,
            })?;
        // Validate the opened object, not a pathname lookup performed before
        // the open. This closes the attacker-controlled-parent race where a
        // checked directory could otherwise be replaced before O_NOFOLLOW is
        // applied. The post-open pathname identity check also fails closed if
        // the name no longer denotes the retained dirfd.
        let metadata = directory.metadata().map_err(|source| PathError::Io {
            path: path.to_owned(),
            source,
        })?;
        validate_private_directory(path, &metadata)?;
        let canonical = fs::canonicalize(path).map_err(|source| PathError::Io {
            path: path.to_owned(),
            source,
        })?;
        if canonical != path {
            return Err(PathError::NonCanonicalRoot(path.to_owned()));
        }
        let named_metadata = fs::symlink_metadata(path).map_err(|source| PathError::Io {
            path: path.to_owned(),
            source,
        })?;
        validate_private_directory(path, &named_metadata)?;
        if metadata.dev() != named_metadata.dev() || metadata.ino() != named_metadata.ino() {
            return Err(PathError::RootIdentityChanged(path.to_owned()));
        }
        Ok(Self {
            path: path.to_owned(),
            directory,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn create_dir(&self, relative: &Path, mode: u32) -> Result<PathBuf, PathError> {
        validate_single_component(relative)?;
        let path = self.path.join(relative);
        mkdirat(self.directory.as_fd(), relative, Mode::from_raw_mode(mode)).map_err(|source| {
            PathError::Openat2 {
                path: relative.to_owned(),
                source,
            }
        })?;
        self.open_directory(relative, mode)?;
        Ok(path)
    }

    pub fn ensure_dir(&self, relative: &Path, mode: u32) -> Result<PathBuf, PathError> {
        validate_single_component(relative)?;
        let path = self.path.join(relative);
        match mkdirat(self.directory.as_fd(), relative, Mode::from_raw_mode(mode)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(source) => {
                return Err(PathError::Openat2 {
                    path: relative.to_owned(),
                    source,
                });
            }
        }
        self.open_directory(relative, mode)?;
        Ok(path)
    }

    pub fn open_directory(&self, relative: &Path, mode: u32) -> Result<File, PathError> {
        validate_relative(relative)?;
        let owned = openat2(
            self.directory.as_fd(),
            relative,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            RESOLVE_PRIVATE,
        )
        .map_err(|source| PathError::Openat2 {
            path: relative.to_owned(),
            source,
        })?;
        let file = File::from(owned);
        let metadata = file.metadata().map_err(|source| PathError::Io {
            path: self.path.join(relative),
            source,
        })?;
        if !directory_metadata_admitted(&metadata, mode) {
            return Err(unsafe_directory(&self.path.join(relative), &metadata, mode));
        }
        Ok(file)
    }

    pub fn open_private_directory(&self, relative: &Path, mode: u32) -> Result<Self, PathError> {
        let directory = self.open_directory(relative, mode)?;
        Ok(Self {
            path: self.path.join(relative),
            directory,
        })
    }

    pub fn open_regular(
        &self,
        relative: &Path,
        writable: bool,
        expected_size: Option<u64>,
        require_executable: bool,
        exact_permissions: Option<u32>,
    ) -> Result<ConfinedFile, PathError> {
        validate_relative(relative)?;
        let access = if writable {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let owned = openat2(
            self.directory.as_fd(),
            relative,
            // A hostile FIFO must not block before its file type is checked.
            // Regular files retain their ordinary read/write semantics.
            access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_PRIVATE,
        )
        .map_err(|source| PathError::Openat2 {
            path: relative.to_owned(),
            source,
        })?;
        let file = File::from(owned);
        let metadata = file.metadata().map_err(|source| PathError::Io {
            path: self.path.join(relative),
            source,
        })?;
        if !regular_file_metadata_admitted(
            &metadata,
            writable,
            expected_size,
            require_executable,
            exact_permissions,
        ) {
            return Err(PathError::UnsafeFile(self.path.join(relative)));
        }
        Ok(ConfinedFile {
            identity: FileIdentity::of_open_file(&file, &metadata, &self.path.join(relative))?,
            file,
        })
    }

    /// Open a read-only regular file that may either be a private `0400`
    /// single-link file or a root-owned immutable `0444` file hardlinked across
    /// concurrent VM restores (e.g. shared golden-snapshot `memory-ranges`).
    pub fn open_shared_ro_regular(
        &self,
        relative: &Path,
        expected_size: Option<u64>,
    ) -> Result<ConfinedFile, PathError> {
        validate_relative(relative)?;
        let owned = openat2(
            self.directory.as_fd(),
            relative,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_PRIVATE,
        )
        .map_err(|source| PathError::Openat2 {
            path: relative.to_owned(),
            source,
        })?;
        let file = File::from(owned);
        let metadata = file.metadata().map_err(|source| PathError::Io {
            path: self.path.join(relative),
            source,
        })?;
        if !shared_ro_regular_file_admitted(
            metadata.file_type().is_file(),
            metadata.uid(),
            metadata.mode(),
            metadata.nlink(),
            metadata.len(),
            current_uid(),
            overflow_uid(),
            expected_size,
        ) {
            return Err(PathError::UnsafeFile(self.path.join(relative)));
        }
        Ok(ConfinedFile {
            identity: FileIdentity::of_open_file(&file, &metadata, &self.path.join(relative))?,
            file,
        })
    }

    pub fn create_regular(
        &self,
        relative: &Path,
        permissions: u32,
        exclusive: bool,
    ) -> Result<ConfinedFile, PathError> {
        validate_single_component(relative)?;
        let mut flags = OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        if exclusive {
            flags |= OFlags::EXCL;
        }
        let owned = openat2(
            self.directory.as_fd(),
            relative,
            flags,
            Mode::from_raw_mode(permissions),
            RESOLVE_PRIVATE,
        )
        .map_err(|source| PathError::Openat2 {
            path: relative.to_owned(),
            source,
        })?;
        let file = File::from(owned);
        let metadata = file.metadata().map_err(|source| PathError::Io {
            path: self.path.join(relative),
            source,
        })?;
        if !metadata.file_type().is_file()
            || metadata.uid() != current_uid()
            || metadata.nlink() != 1
            || metadata.mode() & 0o777 != permissions
        {
            return Err(PathError::UnsafeFile(self.path.join(relative)));
        }
        Ok(ConfinedFile {
            identity: FileIdentity::of_open_file(&file, &metadata, &self.path.join(relative))?,
            file,
        })
    }

    pub fn atomic_replace(
        &self,
        relative: &Path,
        bytes: &[u8],
        final_permissions: u32,
    ) -> Result<(), PathError> {
        self.atomic_replace_with_sync(relative, bytes, final_permissions, true)
    }

    /// Atomically replace `relative` with `bytes` and `final_permissions`
    /// without `fsync`ing the file or parent directory. Used for one-boot
    /// ephemeral inputs (such as the VM boot seed) that are unlinked after boot
    /// and never recovered across a host crash.
    pub fn atomic_replace_ephemeral(
        &self,
        relative: &Path,
        bytes: &[u8],
        final_permissions: u32,
    ) -> Result<(), PathError> {
        self.atomic_replace_with_sync(relative, bytes, final_permissions, false)
    }

    fn atomic_replace_with_sync(
        &self,
        relative: &Path,
        bytes: &[u8],
        final_permissions: u32,
        sync: bool,
    ) -> Result<(), PathError> {
        validate_single_component(relative)?;
        let file_name = relative
            .to_str()
            .ok_or_else(|| PathError::InvalidRelativePath(relative.to_owned()))?;
        let temporary = PathBuf::from(format!(".{file_name}.tmp"));
        let opened = match self.create_regular(&temporary, 0o600, true) {
            Ok(opened) => opened,
            Err(PathError::Openat2 {
                source: rustix::io::Errno::EXIST,
                ..
            }) => {
                // A stale temp is removable only after dirfd-relative nofollow
                // admission proves it is our single-link 0600 regular file.
                self.open_regular(&temporary, true, None, false, Some(0o600))?;
                unlinkat(self.directory.as_fd(), &temporary, AtFlags::empty()).map_err(
                    |source| PathError::Openat2 {
                        path: temporary.clone(),
                        source,
                    },
                )?;
                self.create_regular(&temporary, 0o600, true)?
            }
            Err(error) => return Err(error),
        };
        let operation = (|| {
            let mut file = opened.file();
            file.write_all(bytes).map_err(|source| PathError::Io {
                path: self.path.join(&temporary),
                source,
            })?;
            fchmod(file, Mode::from_raw_mode(final_permissions)).map_err(|source| {
                PathError::Openat2 {
                    path: temporary.clone(),
                    source,
                }
            })?;
            if sync {
                file.sync_all().map_err(|source| PathError::Io {
                    path: self.path.join(&temporary),
                    source,
                })?;
            }
            renameat(
                self.directory.as_fd(),
                &temporary,
                self.directory.as_fd(),
                relative,
            )
            .map_err(|source| PathError::Openat2 {
                path: relative.to_owned(),
                source,
            })?;
            if sync {
                self.directory.sync_all().map_err(|source| PathError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            }
            Ok::<_, PathError>(())
        })();
        if operation.is_err() {
            let _ = unlinkat(self.directory.as_fd(), &temporary, AtFlags::empty());
        }
        operation
    }

    pub fn remove_private_socket(&self, relative: &Path) -> Result<bool, PathError> {
        self.remove_private_socket_with_permissions(relative, &[0o600])
    }

    pub(crate) fn remove_private_socket_with_permissions(
        &self,
        relative: &Path,
        exact_permissions: &[u32],
    ) -> Result<bool, PathError> {
        validate_single_component(relative)?;
        let path = self.path.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                SocketIdentity::capture_with_permissions(&path, exact_permissions)?;
                unlinkat(self.directory.as_fd(), relative, AtFlags::empty()).map_err(|source| {
                    PathError::Openat2 {
                        path: relative.to_owned(),
                        source,
                    }
                })?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(PathError::Io { path, source }),
        }
    }

    pub fn remove_private_regular(
        &self,
        relative: &Path,
        exact_permissions: u32,
    ) -> Result<bool, PathError> {
        validate_single_component(relative)?;
        let path = self.path.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                self.open_regular(relative, false, None, false, Some(exact_permissions))?;
                unlinkat(self.directory.as_fd(), relative, AtFlags::empty()).map_err(|source| {
                    PathError::Openat2 {
                        path: relative.to_owned(),
                        source,
                    }
                })?;
                self.directory.sync_all().map_err(|source| PathError::Io {
                    path: self.path.clone(),
                    source,
                })?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(PathError::Io { path, source }),
        }
    }

    /// Unlink a regular file admitted by [`Self::open_shared_ro_regular`]
    /// (either a private `0400` single-link file or a hardlinked root-owned
    /// `0444` shared RO file such as golden/capture `memory-ranges`).
    pub fn remove_shared_ro_regular(&self, relative: &Path) -> Result<bool, PathError> {
        validate_single_component(relative)?;
        let path = self.path.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                self.open_shared_ro_regular(relative, None)?;
                unlinkat(self.directory.as_fd(), relative, AtFlags::empty()).map_err(|source| {
                    PathError::Openat2 {
                        path: relative.to_owned(),
                        source,
                    }
                })?;
                self.directory.sync_all().map_err(|source| PathError::Io {
                    path: self.path.clone(),
                    source,
                })?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(PathError::Io { path, source }),
        }
    }

    /// Renames the regular file `source` to `destination` in this directory,
    /// replacing a file already there. `false` when there is no `source`.
    pub fn rename_private_regular(
        &self,
        source: &Path,
        destination: &Path,
        exact_permissions: u32,
    ) -> Result<bool, PathError> {
        validate_single_component(source)?;
        validate_single_component(destination)?;
        let path = self.path.join(source);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                self.open_regular(source, false, None, false, Some(exact_permissions))?;
                renameat(
                    self.directory.as_fd(),
                    source,
                    self.directory.as_fd(),
                    destination,
                )
                .map_err(|source| PathError::Openat2 {
                    path: destination.to_owned(),
                    source,
                })?;
                self.directory.sync_all().map_err(|source| PathError::Io {
                    path: self.path.clone(),
                    source,
                })?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(PathError::Io { path, source }),
        }
    }

    pub fn move_private_directory_to(
        &self,
        source: &Path,
        destination_root: &Self,
        destination: &Path,
    ) -> Result<(), PathError> {
        validate_single_component(source)?;
        validate_single_component(destination)?;
        self.open_directory(source, 0o700)?;
        renameat_with(
            self.directory.as_fd(),
            source,
            destination_root.directory.as_fd(),
            destination,
            RenameFlags::NOREPLACE,
        )
        .map_err(|source_error| PathError::Openat2 {
            path: destination_root.path.join(destination),
            source: source_error,
        })?;
        self.directory
            .sync_all()
            .map_err(|source_error| PathError::Io {
                path: self.path.clone(),
                source: source_error,
            })?;
        destination_root
            .directory
            .sync_all()
            .map_err(|source_error| PathError::Io {
                path: destination_root.path.clone(),
                source: source_error,
            })?;
        destination_root.open_directory(destination, 0o700)?;
        Ok(())
    }

    /// Atomically publish a prepared owner-private regular file without ever
    /// replacing an existing content-addressed object. `false` means the
    /// destination already existed and neither pathname was changed.
    pub fn publish_private_regular_no_replace(
        &self,
        source: &Path,
        destination: &Path,
        exact_permissions: u32,
    ) -> Result<bool, PathError> {
        validate_single_component(source)?;
        validate_single_component(destination)?;
        self.open_regular(source, false, None, false, Some(exact_permissions))?;
        match renameat_with(
            self.directory.as_fd(),
            source,
            self.directory.as_fd(),
            destination,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => return Ok(false),
            Err(source_error) => {
                return Err(PathError::Openat2 {
                    path: self.path.join(destination),
                    source: source_error,
                });
            }
        }
        self.directory
            .sync_all()
            .map_err(|source_error| PathError::Io {
                path: self.path.clone(),
                source: source_error,
            })?;
        self.open_regular(destination, false, None, false, Some(exact_permissions))?;
        Ok(true)
    }

    pub fn remove_empty_private_directory(&self, relative: &Path) -> Result<(), PathError> {
        validate_single_component(relative)?;
        self.open_directory(relative, 0o700)?;
        unlinkat(self.directory.as_fd(), relative, AtFlags::REMOVEDIR).map_err(|source| {
            PathError::Openat2 {
                path: self.path.join(relative),
                source,
            }
        })?;
        self.directory.sync_all().map_err(|source| PathError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

impl SocketIdentity {
    /// Capture the private socket at `path`, holding its inode (#3207).
    pub fn capture(path: &Path) -> Result<Self, PathError> {
        Self::capture_with_permissions(path, &[0o600])
    }

    /// Capture the socket at `path` with one of `exact_permissions`, holding
    /// its inode: an `O_PATH` descriptor names the inode the checks admit, and
    /// the path must still name that inode once the descriptor is held. While
    /// the identity (or a clone) lives, a socket bound at the path afterwards
    /// has another inode number on every local filesystem, so comparing with
    /// it detects replacement even where numbers are reused (ext4, overlay).
    pub(crate) fn capture_with_permissions(
        path: &Path,
        exact_permissions: &[u32],
    ) -> Result<Self, PathError> {
        // A symlink opens as itself under O_NOFOLLOW; the socket type check
        // on the held inode refuses it.
        let descriptor = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| PathError::Io {
            path: path.to_owned(),
            source: source.into(),
        })?;
        let held = rustix::fs::fstat(&descriptor).map_err(|source| PathError::Io {
            path: path.to_owned(),
            source: source.into(),
        })?;
        if rustix::fs::FileType::from_raw_mode(held.st_mode) != rustix::fs::FileType::Socket
            || held.st_uid != current_uid()
            || held.st_nlink != 1
            || !exact_permissions.contains(&(held.st_mode & 0o777))
        {
            return Err(PathError::UnsafeSocket(path.to_owned()));
        }
        let named = Self::observe(path, exact_permissions)?;
        if named.device != held.st_dev || named.inode != held.st_ino {
            // The path was replaced between the open and the check.
            return Err(PathError::UnsafeSocket(path.to_owned()));
        }
        Ok(Self {
            pin: crate::supervisor_metadata::legacy::InodePin::holding(descriptor),
            ..named
        })
    }

    /// The socket the path names now, without holding it.
    fn observe(path: &Path, exact_permissions: &[u32]) -> Result<Self, PathError> {
        let metadata = fs::symlink_metadata(path).map_err(|source| PathError::Io {
            path: path.to_owned(),
            source,
        })?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != current_uid()
            || metadata.nlink() != 1
            || !exact_permissions.contains(&(metadata.mode() & 0o777))
        {
            return Err(PathError::UnsafeSocket(path.to_owned()));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            mode: metadata.mode(),
            pin: Default::default(),
        })
    }

    /// Whether `path` still names this socket. It opens nothing, so running
    /// out of descriptors cannot read as a replacement. The comparison is
    /// exact on every local filesystem when this identity is pinned (a
    /// capture); one read back from a stored record compares numbers only.
    pub fn revalidate(&self, path: &Path) -> Result<(), PathError> {
        if &Self::observe(path, &[0o600])? != self {
            return Err(PathError::SocketIdentityChanged(path.to_owned()));
        }
        Ok(())
    }
}

pub fn set_socket_private(path: &Path) -> Result<SocketIdentity, PathError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        PathError::Io {
            path: path.to_owned(),
            source,
        }
    })?;
    SocketIdentity::capture(path)
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and no memory effects.
    unsafe { libc::geteuid() }
}

fn overflow_uid() -> u32 {
    static OVERFLOW_UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *OVERFLOW_UID.get_or_init(|| {
        fs::read_to_string("/proc/sys/kernel/overflowuid")
            .ok()
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(65534)
    })
}

/// Whether `uid` is an admitted owner of a pre-baked container-image catalog
/// record persisted across Pod upgrades (`current_uid()`, `0` when root-sealed,
/// or user-namespace `overflowuid` under `hostUsers: false` when non-root).
pub(crate) fn is_admitted_baked_catalog_uid(uid: u32) -> bool {
    let current = current_uid();
    uid == current || (current != 0 && (uid == 0 || uid == overflow_uid()))
}

fn directory_metadata_admitted(metadata: &Metadata, expected_mode: u32) -> bool {
    directory_mode_and_uid_admitted(
        metadata.is_dir(),
        metadata.uid(),
        metadata.mode() & 0o777,
        current_uid(),
        overflow_uid(),
        expected_mode,
    )
}

fn directory_mode_and_uid_admitted(
    is_dir: bool,
    uid: u32,
    perm: u32,
    current: u32,
    overflow: u32,
    expected_mode: u32,
) -> bool {
    if !is_dir {
        return false;
    }
    if uid == current && (perm == expected_mode || (expected_mode == 0o700 && perm == 0o500)) {
        return true;
    }
    let root_owned = uid == 0 || (current != 0 && uid == overflow);
    expected_mode == 0o700 && root_owned && perm == 0o555
}

fn regular_file_metadata_admitted(
    metadata: &Metadata,
    writable: bool,
    expected_size: Option<u64>,
    require_executable: bool,
    exact_permissions: Option<u32>,
) -> bool {
    regular_file_mode_and_uid_admitted(
        metadata.file_type().is_file(),
        metadata.uid(),
        metadata.mode(),
        metadata.nlink(),
        metadata.len(),
        current_uid(),
        overflow_uid(),
        writable,
        expected_size,
        require_executable,
        exact_permissions,
    )
}

#[expect(clippy::too_many_arguments)]
fn regular_file_mode_and_uid_admitted(
    is_file: bool,
    uid: u32,
    mode: u32,
    nlink: u64,
    len: u64,
    current: u32,
    overflow: u32,
    writable: bool,
    expected_size: Option<u64>,
    require_executable: bool,
    exact_permissions: Option<u32>,
) -> bool {
    if !is_file || nlink != 1 || expected_size.is_some_and(|size| len != size) {
        return false;
    }
    if uid == current {
        if mode & 0o022 == 0
            && (!require_executable || mode & 0o100 != 0)
            && exact_permissions.is_none_or(|permissions| mode & 0o777 == permissions)
        {
            return true;
        }
        // Immutable root-sealed baked-catalog files (0444/0555) opened read-only
        // by a root-running supervisor (e.g. cw-metal-worker) follow the same
        // read-only contract as non-root readers below.
        if uid != 0 || writable || mode & 0o222 != 0 {
            return false;
        }
        if require_executable && mode & 0o111 != 0o111 {
            return false;
        }
        return match exact_permissions {
            Some(0o500) => mode & 0o777 == 0o555,
            Some(0o400) => mode & 0o777 == 0o444,
            Some(permissions) => mode & 0o777 == permissions,
            None => true,
        };
    }
    let root_owned = current != 0 && (uid == 0 || uid == overflow);
    if writable || !root_owned || mode & 0o222 != 0 {
        return false;
    }
    if require_executable && mode & 0o111 != 0o111 {
        return false;
    }
    match exact_permissions {
        Some(0o500) => mode & 0o777 == 0o555,
        Some(0o400) => mode & 0o777 == 0o444,
        Some(permissions) => mode & 0o777 == permissions,
        None => true,
    }
}

#[expect(clippy::too_many_arguments)]
fn shared_ro_regular_file_admitted(
    is_file: bool,
    uid: u32,
    mode: u32,
    nlink: u64,
    len: u64,
    current: u32,
    overflow: u32,
    expected_size: Option<u64>,
) -> bool {
    if regular_file_mode_and_uid_admitted(
        is_file,
        uid,
        mode,
        nlink,
        len,
        current,
        overflow,
        false,
        expected_size,
        false,
        Some(0o400),
    ) {
        return true;
    }
    let root_owned = uid == 0 || (current != 0 && uid == overflow);
    is_file
        && nlink >= 1
        && expected_size.is_none_or(|size| len == size)
        && root_owned
        && mode & 0o222 == 0
        && mode & 0o7777 == 0o444
}

fn validate_private_directory(path: &Path, metadata: &Metadata) -> Result<(), PathError> {
    if !directory_metadata_admitted(metadata, 0o700) {
        return Err(unsafe_directory(path, metadata, 0o700));
    }
    Ok(())
}

/// The refusal for a directory that is not this user's own with exactly
/// `expected_mode`, naming what was found (#3271).
fn unsafe_directory(path: &Path, metadata: &Metadata, expected_mode: u32) -> PathError {
    let file_type = metadata.file_type();
    PathError::UnsafeDirectory {
        path: path.to_owned(),
        found_kind: if file_type.is_dir() {
            "directory"
        } else if file_type.is_file() {
            "file"
        } else if file_type.is_symlink() {
            "symlink"
        } else {
            "special file"
        },
        found_mode: metadata.mode() & 0o7777,
        found_uid: metadata.uid(),
        expected_mode,
        expected_uid: current_uid(),
    }
}

fn validate_relative(path: &Path) -> Result<(), PathError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(PathError::InvalidRelativePath(path.to_owned()));
    }
    Ok(())
}

fn validate_single_component(path: &Path) -> Result<(), PathError> {
    validate_relative(path)?;
    if path.components().count() != 1 {
        return Err(PathError::InvalidRelativePath(path.to_owned()));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("private root must be an absolute path: {0}")]
    RootNotAbsolute(PathBuf),
    #[error("private root must not be a symlink or non-canonical alias: {0}")]
    NonCanonicalRoot(PathBuf),
    #[error("private root pathname changed while it was being admitted: {0}")]
    RootIdentityChanged(PathBuf),
    #[error("invalid confined relative path: {0}")]
    InvalidRelativePath(PathBuf),
    #[error("private root creation requires an existing canonical private parent: {0}")]
    UnsafeCreateParent(PathBuf),
    #[error(
        "unsafe private directory {path}: found a {found_kind} with mode {found_mode:04o} owned by uid {found_uid}; it must be a directory with mode {expected_mode:04o} owned by uid {expected_uid}"
    )]
    UnsafeDirectory {
        path: PathBuf,
        found_kind: &'static str,
        found_mode: u32,
        found_uid: u32,
        expected_mode: u32,
        expected_uid: u32,
    },
    #[error("unsafe private regular file metadata: {0}")]
    UnsafeFile(PathBuf),
    #[error("unsafe private Unix socket metadata: {0}")]
    UnsafeSocket(PathBuf),
    #[error("Unix socket identity changed: {0}")]
    SocketIdentityChanged(PathBuf),
    #[error("confined openat2 failed for {path}: {source}")]
    Openat2 {
        path: PathBuf,
        source: rustix::io::Errno,
    },
    #[error("filesystem operation failed for {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn root() -> (tempfile::TempDir, PrivateRoot) {
        let parent = tempfile::tempdir().unwrap();
        let root_path = parent.path().join("root");
        fs::create_dir(&root_path).unwrap();
        fs::set_permissions(&root_path, fs::Permissions::from_mode(0o700)).unwrap();
        let root = PrivateRoot::open(&root_path).unwrap();
        (parent, root)
    }

    /// #3271: an unsafe directory is named with the mode and owner found and
    /// the ones it must have.
    #[test]
    fn an_unsafe_directory_names_what_was_found_and_what_is_required() {
        let (_parent, root) = root();
        // Made outside PrivateRoot, with its mode set after creation: the
        // process umask (077 on some hosts) would otherwise mask 0755 to a
        // safe 0700, and `create_dir` itself checks the exact mode.
        let shared = root.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let error = root
            .open_private_directory(Path::new("shared"), 0o700)
            .err()
            .unwrap();
        let uid = current_uid();
        assert!(matches!(
            &error,
            PathError::UnsafeDirectory {
                found_kind: "directory",
                found_mode: 0o755,
                expected_mode: 0o700,
                found_uid,
                expected_uid,
                ..
            } if *found_uid == uid && *expected_uid == uid
        ));
        assert!(
            error.to_string().ends_with(&format!(
                "shared: found a directory with mode 0755 owned by uid {uid}; it must be a directory with mode 0700 owned by uid {uid}"
            )),
            "{error}"
        );
    }

    #[test]
    fn openat2_refuses_symlink_and_mount_escape_shapes() {
        let (parent, root) = root();
        let outside = parent.path().join("outside");
        File::create(&outside)
            .unwrap()
            .write_all(b"outside")
            .unwrap();
        symlink(&outside, root.path().join("link")).unwrap();
        assert!(matches!(
            root.open_regular(Path::new("link"), false, None, false, None),
            Err(PathError::Openat2 { .. })
        ));
        for path in ["../outside", "/etc/passwd", "a/../../outside"] {
            assert!(matches!(
                root.open_regular(Path::new(path), false, None, false, None),
                Err(PathError::InvalidRelativePath(_))
            ));
        }
    }

    #[test]
    fn remove_private_regular_admits_exact_file_before_unlink() {
        let (_parent, root) = root();
        root.create_regular(Path::new("seed.raw"), 0o400, true)
            .unwrap();
        assert!(
            root.remove_private_regular(Path::new("seed.raw"), 0o400)
                .unwrap()
        );
        assert!(
            !root
                .remove_private_regular(Path::new("seed.raw"), 0o400)
                .unwrap()
        );

        root.create_regular(Path::new("wrong.raw"), 0o600, true)
            .unwrap();
        assert!(matches!(
            root.remove_private_regular(Path::new("wrong.raw"), 0o400),
            Err(PathError::UnsafeFile(_))
        ));
        assert!(root.path().join("wrong.raw").exists());
    }

    #[test]
    fn rename_private_regular_moves_the_exact_file_over_one_already_there() {
        let (_parent, root) = root();
        assert!(
            !root
                .rename_private_regular(Path::new("a.log"), Path::new("kept.log"), 0o600)
                .unwrap()
        );
        fs::write(root.path().join("kept.log"), "earlier").unwrap();
        fs::set_permissions(
            root.path().join("kept.log"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        root.create_regular(Path::new("a.log"), 0o600, true)
            .unwrap();
        fs::write(root.path().join("a.log"), "this one").unwrap();
        assert!(
            root.rename_private_regular(Path::new("a.log"), Path::new("kept.log"), 0o600)
                .unwrap()
        );
        assert!(!root.path().join("a.log").exists());
        assert_eq!(
            fs::read_to_string(root.path().join("kept.log")).unwrap(),
            "this one"
        );

        // A file that is not the private one asked for stays where it is.
        root.create_regular(Path::new("wrong.log"), 0o400, true)
            .unwrap();
        assert!(matches!(
            root.rename_private_regular(Path::new("wrong.log"), Path::new("kept.log"), 0o600),
            Err(PathError::UnsafeFile(_))
        ));
        assert!(root.path().join("wrong.log").exists());
        assert!(matches!(
            root.rename_private_regular(Path::new("kept.log"), Path::new("../out.log"), 0o600),
            Err(PathError::InvalidRelativePath(_))
        ));
    }

    #[test]
    fn hardlinks_and_world_writable_files_are_refused() {
        let (_parent, root) = root();
        let file = root.path().join("artifact");
        File::create(&file).unwrap().write_all(b"artifact").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&file, root.path().join("second-link")).unwrap();
        assert!(matches!(
            root.open_regular(Path::new("artifact"), false, None, false, None),
            Err(PathError::UnsafeFile(_))
        ));
        fs::remove_file(root.path().join("second-link")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o622)).unwrap();
        assert!(matches!(
            root.open_regular(Path::new("artifact"), false, None, false, None),
            Err(PathError::UnsafeFile(_))
        ));
    }

    #[test]
    fn open_regular_refuses_a_directory() {
        let (_parent, root) = root();
        let directory = root.path().join("not-a-file");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(matches!(
            root.open_regular(Path::new("not-a-file"), false, None, false, None),
            Err(PathError::UnsafeFile(path)) if path == directory
        ));
    }

    #[test]
    fn open_regular_refuses_a_fifo_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        let (_parent, root) = root();
        let fifo = CString::new(root.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            root.open_regular(Path::new("fifo"), false, None, false, None),
            Err(PathError::UnsafeFile(_))
        ));
    }

    #[test]
    fn socket_identity_detects_replacement() {
        let (_parent, root) = root();
        let socket = root.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let identity = set_socket_private(&socket).unwrap();
        drop(listener);
        fs::remove_file(&socket).unwrap();
        let _replacement = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            identity.revalidate(&socket),
            Err(PathError::SocketIdentityChanged(_))
        ));
    }

    #[test]
    fn atomic_replace_recovers_owned_temp_but_refuses_symlink_temp() {
        let (parent, root) = root();
        let stale = root.path().join(".state.json.tmp");
        File::create(&stale).unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        root.atomic_replace(Path::new("state.json"), b"first", 0o600)
            .unwrap();
        assert_eq!(fs::read(root.path().join("state.json")).unwrap(), b"first");

        let outside = parent.path().join("outside-temp-target");
        File::create(&outside).unwrap();
        symlink(&outside, &stale).unwrap();
        assert!(
            root.atomic_replace(Path::new("state.json"), b"second", 0o600)
                .is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"");
        assert_eq!(fs::read(root.path().join("state.json")).unwrap(), b"first");
    }

    #[test]
    fn private_directory_move_is_no_replace_and_durable() {
        let (_parent, root) = root();
        root.create_dir(Path::new("source"), 0o700).unwrap();
        let destination_path = root.create_dir(Path::new("destination"), 0o700).unwrap();
        let destination = PrivateRoot::open(&destination_path).unwrap();

        root.move_private_directory_to(Path::new("source"), &destination, Path::new("moved"))
            .unwrap();
        assert!(!root.path().join("source").exists());
        assert!(destination.path().join("moved").is_dir());

        root.create_dir(Path::new("second"), 0o700).unwrap();
        assert!(matches!(
            root.move_private_directory_to(Path::new("second"), &destination, Path::new("moved"),),
            Err(PathError::Openat2 {
                source: rustix::io::Errno::EXIST,
                ..
            })
        ));
        assert!(root.path().join("second").is_dir());
        assert!(destination.path().join("moved").is_dir());
    }

    #[test]
    fn private_regular_publish_is_no_replace_and_leaves_loser_intact() {
        let (_parent, root) = root();
        for name in ["first", "second"] {
            let mut file = root
                .create_regular(Path::new(name), 0o400, true)
                .unwrap()
                .into_file();
            file.write_all(name.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        assert!(
            root.publish_private_regular_no_replace(
                Path::new("first"),
                Path::new("published"),
                0o400,
            )
            .unwrap()
        );
        assert!(
            !root
                .publish_private_regular_no_replace(
                    Path::new("second"),
                    Path::new("published"),
                    0o400,
                )
                .unwrap()
        );
        assert_eq!(fs::read(root.path().join("published")).unwrap(), b"first");
        assert_eq!(fs::read(root.path().join("second")).unwrap(), b"second");
    }

    #[test]
    fn immutable_root_and_overflow_uid_objects_are_admitted_read_only_only() {
        // Root (0) and userns overflowuid (65534) 0555 directories are admitted for uid 1000.
        assert!(directory_mode_and_uid_admitted(
            true, 0, 0o555, 1000, 65534, 0o700
        ));
        assert!(directory_mode_and_uid_admitted(
            true, 65534, 0o555, 1000, 65534, 0o700
        ));
        // Writable root directories (0755) or foreign unprivileged owners (2000) are refused.
        assert!(!directory_mode_and_uid_admitted(
            true, 0, 0o755, 1000, 65534, 0o700
        ));
        assert!(!directory_mode_and_uid_admitted(
            true, 2000, 0o555, 1000, 65534, 0o700
        ));
        // When running as root (0), overflowuid (65534) is not admitted, while
        // root-owned immutable 0555 directories (baked read-only catalog) are
        // admitted and writable 0755/0777 directories remain refused.
        assert!(!directory_mode_and_uid_admitted(
            true, 65534, 0o555, 0, 65534, 0o700
        ));
        assert!(directory_mode_and_uid_admitted(
            true, 0, 0o555, 0, 65534, 0o700
        ));
        assert!(!directory_mode_and_uid_admitted(
            true, 0, 0o755, 0, 65534, 0o700
        ));
        assert!(!directory_mode_and_uid_admitted(
            true, 0, 0o777, 0, 65534, 0o700
        ));
        // Root-running supervisor opening root-owned immutable 0444/0555 files read-only.
        assert!(regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100444,
            1,
            16,
            0,
            65534,
            false,
            Some(16),
            false,
            Some(0o400)
        ));
        assert!(regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100555,
            1,
            16,
            0,
            65534,
            false,
            Some(16),
            true,
            Some(0o500)
        ));
        assert!(!regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100444,
            1,
            16,
            0,
            65534,
            true,
            Some(16),
            false,
            Some(0o400)
        ));

        // 0444 data and 0555 executable files owned by 0 or 65534 are admitted read-only.
        assert!(regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100444,
            1,
            16,
            1000,
            65534,
            false,
            Some(16),
            false,
            Some(0o400)
        ));
        assert!(regular_file_mode_and_uid_admitted(
            true,
            65534,
            0o100555,
            1,
            32,
            1000,
            65534,
            false,
            Some(32),
            true,
            Some(0o500)
        ));
        // Any write bit (0644), writable open, hardlink (nlink=2), or foreign uid is refused.
        assert!(!regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100644,
            1,
            16,
            1000,
            65534,
            false,
            Some(16),
            false,
            Some(0o400)
        ));
        assert!(!regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100444,
            1,
            16,
            1000,
            65534,
            true,
            Some(16),
            false,
            Some(0o400)
        ));
        assert!(!regular_file_mode_and_uid_admitted(
            true,
            0,
            0o100444,
            2,
            16,
            1000,
            65534,
            false,
            Some(16),
            false,
            Some(0o400)
        ));
        assert!(!regular_file_mode_and_uid_admitted(
            true,
            2000,
            0o100444,
            1,
            16,
            1000,
            65534,
            false,
            Some(16),
            false,
            Some(0o400)
        ));
        // Sealed root-owned 0444 files hardlinked across concurrent VM
        // golden-snapshot restores (nlink > 1) are admitted via
        // `shared_ro_regular_file_admitted` for both unprivileged and root
        // callers, while hardlinked user-owned, writable, or 0400 private files
        // remain refused.
        assert!(shared_ro_regular_file_admitted(
            true,
            0,
            0o100444,
            4,
            16,
            200010,
            65534,
            Some(16),
        ));
        assert!(shared_ro_regular_file_admitted(
            true,
            0,
            0o100444,
            4,
            16,
            0,
            65534,
            Some(16),
        ));
        assert!(shared_ro_regular_file_admitted(
            true,
            200010,
            0o100400,
            1,
            16,
            200010,
            65534,
            Some(16),
        ));
        assert!(!shared_ro_regular_file_admitted(
            true,
            0,
            0o100644,
            4,
            16,
            200010,
            65534,
            Some(16),
        ));
        assert!(!shared_ro_regular_file_admitted(
            true,
            200010,
            0o100444,
            2,
            16,
            200010,
            65534,
            Some(16),
        ));
        assert!(!shared_ro_regular_file_admitted(
            true,
            0,
            0o100400,
            2,
            16,
            0,
            65534,
            Some(16),
        ));
        // Special mode bits (setuid/setgid/sticky) on 0444 must be rejected.
        assert!(!shared_ro_regular_file_admitted(
            true,
            0,
            0o104444,
            2,
            16,
            200010,
            65534,
            Some(16),
        ));
    }

    #[test]
    fn atomic_replace_ephemeral_replaces_with_final_mode_and_refuses_symlink_temp() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = PrivateRoot::open(dir.path()).unwrap();

        root.atomic_replace_ephemeral(Path::new("seed.bin"), b"first-seed", 0o400)
            .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("seed.bin")).unwrap(),
            b"first-seed"
        );
        let mode = std::fs::metadata(dir.path().join("seed.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400);

        root.atomic_replace_ephemeral(Path::new("seed.bin"), b"second-seed", 0o400)
            .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("seed.bin")).unwrap(),
            b"second-seed"
        );

        let decoy = dir.path().join("decoy");
        std::fs::write(&decoy, b"untouched").unwrap();
        std::os::unix::fs::symlink(&decoy, dir.path().join(".seed.bin.tmp")).unwrap();
        assert!(
            root.atomic_replace_ephemeral(Path::new("seed.bin"), b"evil", 0o400)
                .is_err()
        );
        assert_eq!(std::fs::read(&decoy).unwrap(), b"untouched");
        assert_eq!(
            std::fs::read(dir.path().join("seed.bin")).unwrap(),
            b"second-seed"
        );
    }

    #[test]
    fn remove_shared_ro_regular_removes_admitted_and_refuses_writable_or_symlink() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = PrivateRoot::open(dir.path()).unwrap();

        // Missing file returns Ok(false).
        assert!(!root.remove_shared_ro_regular(Path::new("missing")).unwrap());

        // Admitted 0o400 single-link file is removed cleanly.
        let ro_path = dir.path().join("memory-ranges");
        std::fs::write(&ro_path, b"pages").unwrap();
        std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            root.remove_shared_ro_regular(Path::new("memory-ranges"))
                .unwrap()
        );
        assert!(!ro_path.exists());

        // Writable 0o600 file is refused fail-closed.
        let rw_path = dir.path().join("writable");
        std::fs::write(&rw_path, b"rw").unwrap();
        std::fs::set_permissions(&rw_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            root.remove_shared_ro_regular(Path::new("writable"))
                .is_err()
        );
        assert!(rw_path.exists());

        // Symlink is refused fail-closed via O_NOFOLLOW.
        let sym_path = dir.path().join("sym");
        std::os::unix::fs::symlink(&rw_path, &sym_path).unwrap();
        assert!(root.remove_shared_ro_regular(Path::new("sym")).is_err());
    }
}
