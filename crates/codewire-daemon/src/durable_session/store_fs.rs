//! Symlink-safe, descriptor-pinned filesystem operations for the durable
//! session store.
//!
//! Every store open on Linux uses `openat2` with
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, `fchmod` on the
//! opened descriptor, and `unlinkat`/`renameat` relative to the pinned parent
//! directory descriptor. Non-Linux Unix targets use `O_NOFOLLOW | O_CLOEXEC`
//! and descriptor-based `File::set_permissions`.

use std::fs::File;
use std::path::Path;

use super::SessionError;

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;

    use rustix::fs::{
        AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, fchmod, fstat, fsync, mkdirat, open,
        openat2, renameat, statat, unlinkat,
    };

    use super::super::SessionError;

    const RESOLVE_STORE: ResolveFlags = ResolveFlags::BENEATH
        .union(ResolveFlags::NO_SYMLINKS)
        .union(ResolveFlags::NO_XDEV);
    const MAX_OPENAT2_RETRIES: usize = 8;
    const MAX_REMOVE_DEPTH: usize = 8;

    fn openat2_beneath<Fd: AsFd>(
        dirfd: Fd,
        name: &str,
        flags: OFlags,
        mode: Mode,
    ) -> rustix::io::Result<OwnedFd> {
        for _ in 0..MAX_OPENAT2_RETRIES {
            match openat2(dirfd.as_fd(), name, flags, mode, RESOLVE_STORE) {
                Err(rustix::io::Errno::AGAIN) => continue,
                other => return other,
            }
        }
        openat2(dirfd.as_fd(), name, flags, mode, RESOLVE_STORE)
    }

    fn is_traversal_error(err: rustix::io::Errno) -> bool {
        matches!(
            err,
            rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::XDEV
        )
    }

    fn open_dir_nofollow(path: &Path, context: &str) -> Result<OwnedFd, SessionError> {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "{context} must not be a symlink or non-directory: {}",
                    path.display()
                ))
            } else {
                SessionError::Internal(format!("open {context} {}: {error}", path.display()))
            }
        })?;
        let stat = fstat(&fd).map_err(|error| {
            SessionError::Internal(format!("stat {context} {}: {error}", path.display()))
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(SessionError::FailedPrecondition(format!(
                "{context} is not a directory: {}",
                path.display()
            )));
        }
        Ok(fd)
    }

    fn open_child_dir_beneath(
        parent: &OwnedFd,
        name: &str,
        context: &str,
    ) -> Result<OwnedFd, SessionError> {
        let fd = openat2_beneath(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "{context} must not traverse a symlink or non-directory: {name}"
                ))
            } else {
                SessionError::Internal(format!("open {context} {name}: {error}"))
            }
        })?;
        let stat = fstat(&fd)
            .map_err(|error| SessionError::Internal(format!("stat {context} {name}: {error}")))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(SessionError::FailedPrecondition(format!(
                "{context} is not a directory: {name}"
            )));
        }
        Ok(fd)
    }

    fn open_session_dir(root: &Path, session_id: &str) -> Result<OwnedFd, SessionError> {
        let root_fd = open_dir_nofollow(root, "session store root")?;
        open_child_dir_beneath(&root_fd, session_id, "session directory")
    }

    fn ensure_regular_file(fd: &OwnedFd, name: &str) -> Result<(), SessionError> {
        let stat = fstat(fd).map_err(|error| {
            SessionError::Internal(format!("stat session file {name}: {error}"))
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(SessionError::FailedPrecondition(format!(
                "session state entry must be a regular file: {name}"
            )));
        }
        Ok(())
    }

    pub(crate) fn ensure_store_root(anchor: &Path, relative: &[&str]) -> Result<(), SessionError> {
        if !anchor.exists() {
            // Check symlink_metadata first so a dangling symlink at `anchor`
            // is refused rather than followed.
            if std::fs::symlink_metadata(anchor).is_ok() {
                return Err(SessionError::FailedPrecondition(format!(
                    "session store anchor must not be a symlink: {}",
                    anchor.display()
                )));
            }
            crate::private_files::ensure_private_directory(anchor, 0o700).map_err(|error| {
                SessionError::Internal(format!(
                    "create session store anchor {}: {error}",
                    anchor.display()
                ))
            })?;
        }
        let mut current = open_dir_nofollow(anchor, "session store anchor")?;
        for component in relative {
            let next = match openat2_beneath(
                &current,
                component,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(&current, *component, Mode::from_raw_mode(0o700)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(error) => {
                            return Err(SessionError::Internal(format!(
                                "create session store directory {component}: {error}"
                            )));
                        }
                    }
                    open_child_dir_beneath(&current, component, "session store directory")?
                }
                Err(error) if is_traversal_error(error) => {
                    let full = relative.iter().fold(anchor.to_path_buf(), |p, c| p.join(c));
                    return Err(SessionError::FailedPrecondition(format!(
                        "create session store {}: must not traverse a symlink or non-directory ({component})",
                        full.display()
                    )));
                }
                Err(error) => {
                    return Err(SessionError::Internal(format!(
                        "open session store directory {component}: {error}"
                    )));
                }
            };
            current = next;
        }
        fchmod(&current, Mode::from_raw_mode(0o700)).map_err(|error| {
            SessionError::Internal(format!("set session store root permissions: {error}"))
        })?;
        Ok(())
    }

    pub(crate) fn set_private_directory_permissions(path: &Path) -> Result<(), SessionError> {
        let fd = open_dir_nofollow(path, "session directory")?;
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|error| {
            SessionError::Internal(format!(
                "set session directory permissions {}: {error}",
                path.display()
            ))
        })
    }

    pub(crate) fn create_session_dir_and_output(
        root: &Path,
        session_id: &str,
        output_file: &str,
    ) -> Result<bool, SessionError> {
        let root_fd = open_dir_nofollow(root, "session store root")?;
        match mkdirat(&root_fd, session_id, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => return Ok(false),
            Err(error) => {
                return Err(SessionError::Internal(format!(
                    "create session directory {session_id}: {error}"
                )));
            }
        }
        let dir_fd = open_child_dir_beneath(&root_fd, session_id, "session directory")?;
        fchmod(&dir_fd, Mode::from_raw_mode(0o700)).map_err(|error| {
            SessionError::Internal(format!(
                "set session directory permissions {session_id}: {error}"
            ))
        })?;
        let file_fd = openat2_beneath(
            &dir_fd,
            output_file,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "session output must not traverse a symlink: {output_file}"
                ))
            } else {
                SessionError::Internal(format!("create session output {output_file}: {error}"))
            }
        })?;
        fchmod(&file_fd, Mode::from_raw_mode(0o600)).map_err(|error| {
            SessionError::Internal(format!(
                "set session output permissions {output_file}: {error}"
            ))
        })?;
        fsync(&file_fd).map_err(|error| {
            SessionError::Internal(format!("sync session output {output_file}: {error}"))
        })?;
        Ok(true)
    }

    pub(crate) fn read_session_file(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<Vec<u8>, SessionError> {
        let mut file = open_session_file_read(root, session_id, file_name)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| {
            SessionError::Internal(format!("read session file {file_name}: {error}"))
        })?;
        Ok(bytes)
    }

    pub(crate) fn open_session_file_read(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let dir_fd = open_session_dir(root, session_id)?;
        let file_fd = openat2_beneath(
            &dir_fd,
            file_name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "session file must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session file {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file_fd, file_name)?;
        Ok(File::from(file_fd))
    }

    pub(crate) fn open_session_file_append(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let dir_fd = open_session_dir(root, session_id)?;
        let file_fd = openat2_beneath(
            &dir_fd,
            file_name,
            OFlags::WRONLY | OFlags::APPEND | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "session output must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session output {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file_fd, file_name)?;
        Ok(File::from(file_fd))
    }

    pub(crate) fn open_session_file_read_write(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let dir_fd = open_session_dir(root, session_id)?;
        let file_fd = openat2_beneath(
            &dir_fd,
            file_name,
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            if is_traversal_error(error) {
                SessionError::FailedPrecondition(format!(
                    "session output must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session output {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file_fd, file_name)?;
        Ok(File::from(file_fd))
    }

    pub(crate) fn create_temp_session_file(
        root: &Path,
        session_id: &str,
        temp_name: &str,
    ) -> Result<File, SessionError> {
        let dir_fd = open_session_dir(root, session_id)?;
        match statat(&dir_fd, temp_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(SessionError::FailedPrecondition(format!(
                        "session temporary entry must not be a symlink or non-regular file: {temp_name}"
                    )));
                }
                unlinkat(&dir_fd, temp_name, AtFlags::empty()).map_err(|error| {
                    SessionError::Internal(format!(
                        "remove stale session temporary file {temp_name}: {error}"
                    ))
                })?;
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(SessionError::Internal(format!(
                    "inspect session temporary file {temp_name}: {error}"
                )));
            }
        }
        let file_fd = openat2_beneath(
            &dir_fd,
            temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| {
            if is_traversal_error(error) || error == rustix::io::Errno::EXIST {
                SessionError::FailedPrecondition(format!(
                    "session temporary entry refused: {temp_name}"
                ))
            } else {
                SessionError::Internal(format!(
                    "create session temporary file {temp_name}: {error}"
                ))
            }
        })?;
        fchmod(&file_fd, Mode::from_raw_mode(0o600)).map_err(|error| {
            SessionError::Internal(format!(
                "set session temporary file permissions {temp_name}: {error}"
            ))
        })?;
        Ok(File::from(file_fd))
    }

    pub(crate) fn rename_session_file(
        root: &Path,
        session_id: &str,
        from: &str,
        to: &str,
        sync_dir: bool,
    ) -> Result<(), SessionError> {
        let dir_fd = open_session_dir(root, session_id)?;
        renameat(&dir_fd, from, &dir_fd, to).map_err(|error| {
            SessionError::Internal(format!("replace session file {to}: {error}"))
        })?;
        if sync_dir {
            fsync(&dir_fd).map_err(|error| {
                SessionError::Internal(format!("sync session directory {session_id}: {error}"))
            })?;
        }
        Ok(())
    }

    pub(crate) fn retire_session_dir(
        root: &Path,
        session_id: &str,
        retired_name: &str,
    ) -> Result<(), SessionError> {
        let root_fd = open_dir_nofollow(root, "session store root")?;
        renameat(&root_fd, session_id, &root_fd, retired_name).map_err(|error| {
            SessionError::Internal(format!("retire expired session record: {error}"))
        })
    }

    pub(crate) fn remove_retired_entry(
        root: &Path,
        retired_name: &str,
    ) -> Result<(), SessionError> {
        let root_fd = open_dir_nofollow(root, "session store root")?;
        remove_tree_nofollow(&root_fd, retired_name, 0)
    }

    fn remove_tree_nofollow(
        parent: &OwnedFd,
        name: &str,
        depth: usize,
    ) -> Result<(), SessionError> {
        if depth > MAX_REMOVE_DEPTH {
            return Err(SessionError::FailedPrecondition(
                "retired session directory exceeds maximum nesting depth".into(),
            ));
        }
        let dir_fd = match openat2_beneath(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) if depth == 0 => {
                return Err(SessionError::Internal(format!(
                    "remove retired session record: {name} is not a directory"
                )));
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                // Nested symlink or regular file: unlink the entry itself without following.
                match unlinkat(parent, name, AtFlags::empty()) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => return Ok(()),
                    Err(error) => {
                        return Err(SessionError::Internal(format!(
                            "remove retired session record: {error}"
                        )));
                    }
                }
            }
            Err(error) => {
                return Err(SessionError::Internal(format!(
                    "open retired session record: {error}"
                )));
            }
        };
        let mut children = Vec::new();
        for item in Dir::read_from(&dir_fd).map_err(|error| {
            SessionError::Internal(format!("read retired session record: {error}"))
        })? {
            let entry = item.map_err(|error| {
                SessionError::Internal(format!("read retired session entry: {error}"))
            })?;
            let child = entry.file_name().to_string_lossy().into_owned();
            if child != "." && child != ".." {
                children.push(child);
            }
        }
        for child in children {
            match unlinkat(&dir_fd, child.as_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(rustix::io::Errno::ISDIR | rustix::io::Errno::PERM) => {
                    remove_tree_nofollow(&dir_fd, &child, depth + 1)?;
                }
                Err(error) => {
                    return Err(SessionError::Internal(format!(
                        "remove retired session child: {error}"
                    )));
                }
            }
        }
        match unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(SessionError::Internal(format!(
                "remove retired session record: {error}"
            ))),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io::Read as _;
    use std::path::Path;

    use super::super::SessionError;

    #[cfg(unix)]
    fn open_nofollow_flags(extra: libc::c_int) -> libc::c_int {
        libc::O_NOFOLLOW | libc::O_CLOEXEC | extra
    }

    #[cfg(unix)]
    fn is_traversal_error(error: &std::io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::ELOOP) | Some(libc::ENOTDIR)
        )
    }

    #[cfg(not(unix))]
    fn is_traversal_error(_error: &std::io::Error) -> bool {
        false
    }

    fn verify_dir_nofollow(path: &Path, context: &str) -> Result<File, SessionError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(open_nofollow_flags(libc::O_DIRECTORY));
        }
        let dir = opts.open(path).map_err(|error| {
            if is_traversal_error(&error) {
                SessionError::FailedPrecondition(format!(
                    "{context} must not be a symlink or non-directory: {}",
                    path.display()
                ))
            } else {
                SessionError::Internal(format!("open {context} {}: {error}", path.display()))
            }
        })?;
        let metadata = dir.metadata().map_err(|error| {
            SessionError::Internal(format!("stat {context} {}: {error}", path.display()))
        })?;
        if !metadata.is_dir() {
            return Err(SessionError::FailedPrecondition(format!(
                "{context} is not a directory: {}",
                path.display()
            )));
        }
        Ok(dir)
    }

    fn ensure_regular_file(file: &File, name: &str) -> Result<(), SessionError> {
        let metadata = file.metadata().map_err(|error| {
            SessionError::Internal(format!("stat session file {name}: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(SessionError::FailedPrecondition(format!(
                "session state entry must be a regular file: {name}"
            )));
        }
        Ok(())
    }

    pub(crate) fn ensure_store_root(anchor: &Path, relative: &[&str]) -> Result<(), SessionError> {
        if !anchor.exists() {
            if fs::symlink_metadata(anchor).is_ok() {
                return Err(SessionError::FailedPrecondition(format!(
                    "session store anchor must not be a symlink: {}",
                    anchor.display()
                )));
            }
            crate::private_files::ensure_private_directory(anchor, 0o700).map_err(|error| {
                SessionError::Internal(format!(
                    "create session store anchor {}: {error}",
                    anchor.display()
                ))
            })?;
        }
        let _ = verify_dir_nofollow(anchor, "session store anchor")?;
        let mut current = anchor.to_path_buf();
        for component in relative {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(SessionError::FailedPrecondition(format!(
                        "create session store {}: must not traverse a symlink or non-directory",
                        current.display()
                    )));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match fs::create_dir(&current) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(err) => {
                            return Err(SessionError::Internal(format!(
                                "create session store directory {}: {err}",
                                current.display()
                            )));
                        }
                    }
                }
                Err(error) => {
                    return Err(SessionError::Internal(format!(
                        "inspect session store directory {}: {error}",
                        current.display()
                    )));
                }
            }
            let _ = verify_dir_nofollow(&current, "session store directory")?;
        }
        set_private_directory_permissions(&current)
    }

    pub(crate) fn set_private_directory_permissions(path: &Path) -> Result<(), SessionError> {
        let dir = verify_dir_nofollow(path, "session directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            dir.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|error| {
                    SessionError::Internal(format!(
                        "set session directory permissions {}: {error}",
                        path.display()
                    ))
                })?;
        }
        let _ = dir;
        Ok(())
    }

    pub(crate) fn create_session_dir_and_output(
        root: &Path,
        session_id: &str,
        output_file: &str,
    ) -> Result<bool, SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let directory = root.join(session_id);
        match fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(error) => {
                return Err(SessionError::Internal(format!(
                    "create session directory {}: {error}",
                    directory.display()
                )));
            }
        }
        set_private_directory_permissions(&directory)?;
        let output_path = directory.join(output_file);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(open_nofollow_flags(0));
        }
        let file = opts.open(&output_path).map_err(|error| {
            SessionError::Internal(format!(
                "create session output {}: {error}",
                output_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    SessionError::Internal(format!(
                        "set session output permissions {}: {error}",
                        output_path.display()
                    ))
                })?;
        }
        file.sync_all().map_err(|error| {
            SessionError::Internal(format!(
                "sync session output {}: {error}",
                output_path.display()
            ))
        })?;
        Ok(true)
    }

    pub(crate) fn read_session_file(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<Vec<u8>, SessionError> {
        let mut file = open_session_file_read(root, session_id, file_name)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| {
            SessionError::Internal(format!("read session file {file_name}: {error}"))
        })?;
        Ok(bytes)
    }

    pub(crate) fn open_session_file_read(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let dir = root.join(session_id);
        let _ = verify_dir_nofollow(&dir, "session directory")?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(open_nofollow_flags(libc::O_NONBLOCK));
        }
        let file = opts.open(dir.join(file_name)).map_err(|error| {
            if is_traversal_error(&error) {
                SessionError::FailedPrecondition(format!(
                    "session file must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session file {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file, file_name)?;
        Ok(file)
    }

    pub(crate) fn open_session_file_append(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let dir = root.join(session_id);
        let _ = verify_dir_nofollow(&dir, "session directory")?;
        let mut opts = OpenOptions::new();
        opts.append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(open_nofollow_flags(libc::O_NONBLOCK));
        }
        let file = opts.open(dir.join(file_name)).map_err(|error| {
            if is_traversal_error(&error) {
                SessionError::FailedPrecondition(format!(
                    "session output must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session output {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file, file_name)?;
        Ok(file)
    }

    pub(crate) fn open_session_file_read_write(
        root: &Path,
        session_id: &str,
        file_name: &str,
    ) -> Result<File, SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let dir = root.join(session_id);
        let _ = verify_dir_nofollow(&dir, "session directory")?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(open_nofollow_flags(libc::O_NONBLOCK));
        }
        let file = opts.open(dir.join(file_name)).map_err(|error| {
            if is_traversal_error(&error) {
                SessionError::FailedPrecondition(format!(
                    "session output must not be a symlink: {file_name}"
                ))
            } else {
                SessionError::Internal(format!("open session output {file_name}: {error}"))
            }
        })?;
        ensure_regular_file(&file, file_name)?;
        Ok(file)
    }

    pub(crate) fn create_temp_session_file(
        root: &Path,
        session_id: &str,
        temp_name: &str,
    ) -> Result<File, SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let dir = root.join(session_id);
        let _ = verify_dir_nofollow(&dir, "session directory")?;
        let temp_path = dir.join(temp_name);
        match fs::symlink_metadata(&temp_path) {
            Ok(meta) if meta.file_type().is_file() => {
                fs::remove_file(&temp_path).map_err(|error| {
                    SessionError::Internal(format!(
                        "remove stale session temporary file {temp_name}: {error}"
                    ))
                })?;
            }
            Ok(_) => {
                return Err(SessionError::FailedPrecondition(format!(
                    "session temporary entry must not be a symlink or non-regular file: {temp_name}"
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SessionError::Internal(format!(
                    "inspect session temporary file {temp_name}: {error}"
                )));
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(open_nofollow_flags(0));
        }
        let file = opts.open(&temp_path).map_err(|error| {
            SessionError::Internal(format!(
                "create session temporary file {temp_name}: {error}"
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    SessionError::Internal(format!(
                        "set session temporary file permissions {temp_name}: {error}"
                    ))
                })?;
        }
        Ok(file)
    }

    pub(crate) fn rename_session_file(
        root: &Path,
        session_id: &str,
        from: &str,
        to: &str,
        sync_dir: bool,
    ) -> Result<(), SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let dir = root.join(session_id);
        let dir_file = verify_dir_nofollow(&dir, "session directory")?;
        fs::rename(dir.join(from), dir.join(to)).map_err(|error| {
            SessionError::Internal(format!("replace session file {to}: {error}"))
        })?;
        if sync_dir {
            dir_file.sync_all().map_err(|error| {
                SessionError::Internal(format!("sync session directory {session_id}: {error}"))
            })?;
        }
        Ok(())
    }

    pub(crate) fn retire_session_dir(
        root: &Path,
        session_id: &str,
        retired_name: &str,
    ) -> Result<(), SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        fs::rename(root.join(session_id), root.join(retired_name)).map_err(|error| {
            SessionError::Internal(format!("retire expired session record: {error}"))
        })
    }

    pub(crate) fn remove_retired_entry(
        root: &Path,
        retired_name: &str,
    ) -> Result<(), SessionError> {
        let _ = verify_dir_nofollow(root, "session store root")?;
        let path = root.join(retired_name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_dir() => Err(SessionError::Internal(format!(
                "remove retired session record: {retired_name} is not a directory"
            ))),
            Ok(_) => fs::remove_dir_all(&path).map_err(|error| {
                SessionError::Internal(format!("remove retired session record: {error}"))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(SessionError::Internal(format!(
                "inspect retired session record: {error}"
            ))),
        }
    }
}

pub(crate) fn ensure_store_root(anchor: &Path, relative: &[&str]) -> Result<(), SessionError> {
    imp::ensure_store_root(anchor, relative)
}

pub(crate) fn set_private_directory_permissions(path: &Path) -> Result<(), SessionError> {
    imp::set_private_directory_permissions(path)
}

pub(crate) fn create_session_dir_and_output(
    root: &Path,
    session_id: &str,
    output_file: &str,
) -> Result<bool, SessionError> {
    imp::create_session_dir_and_output(root, session_id, output_file)
}

pub(crate) fn read_session_file(
    root: &Path,
    session_id: &str,
    file_name: &str,
) -> Result<Vec<u8>, SessionError> {
    imp::read_session_file(root, session_id, file_name)
}

pub(crate) fn open_session_file_read(
    root: &Path,
    session_id: &str,
    file_name: &str,
) -> Result<File, SessionError> {
    imp::open_session_file_read(root, session_id, file_name)
}

pub(crate) fn open_session_file_append(
    root: &Path,
    session_id: &str,
    file_name: &str,
) -> Result<File, SessionError> {
    imp::open_session_file_append(root, session_id, file_name)
}

pub(crate) fn open_session_file_read_write(
    root: &Path,
    session_id: &str,
    file_name: &str,
) -> Result<File, SessionError> {
    imp::open_session_file_read_write(root, session_id, file_name)
}

pub(crate) fn create_temp_session_file(
    root: &Path,
    session_id: &str,
    temp_name: &str,
) -> Result<File, SessionError> {
    imp::create_temp_session_file(root, session_id, temp_name)
}

pub(crate) fn rename_session_file(
    root: &Path,
    session_id: &str,
    from: &str,
    to: &str,
    sync_dir: bool,
) -> Result<(), SessionError> {
    imp::rename_session_file(root, session_id, from, to, sync_dir)
}

pub(crate) fn retire_session_dir(
    root: &Path,
    session_id: &str,
    retired_name: &str,
) -> Result<(), SessionError> {
    imp::retire_session_dir(root, session_id, retired_name)
}

pub(crate) fn remove_retired_entry(root: &Path, retired_name: &str) -> Result<(), SessionError> {
    imp::remove_retired_entry(root, retired_name)
}
