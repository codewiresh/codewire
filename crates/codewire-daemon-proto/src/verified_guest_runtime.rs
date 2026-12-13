//! Verified sealed-memfd launcher for retained guest `cw` binaries
//! (`/run/codewire-runtime/cw/<64-hex>/cw`).
//!
//! Shared between local-VM CLI managed agent control (`native_host`) and
//! orchestration Mesh peer operations targeting BYOM Metal Host VMs (#7478) so
//! every `_agent-control` and `_agent-driver` invocation uses the identical
//! digest-pinned, symlink-refusing sealed memfd launcher.

pub const RUNTIME_ROOT: &str = "/run/codewire-runtime/cw";
pub const MAX_ARGUMENTS: usize = 64;
pub const MAX_ARGUMENT_BYTES: usize = 64 * 1024;

/// Validates `executable` as `/run/codewire-runtime/cw/<64-lowercase-hex>/cw`.
pub fn valid_pinned_executable(executable: &str) -> bool {
    let digest = executable
        .strip_prefix(RUNTIME_ROOT)
        .and_then(|suffix| suffix.strip_prefix('/'))
        .and_then(|suffix| suffix.strip_suffix("/cw"));
    digest.is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Builds the verified sealed-memfd launcher argv for `executable` and
/// `arguments`. Arguments are separate argv entries; the script never
/// interpolates them.
pub fn command(executable: &str, arguments: &[String]) -> Result<Vec<String>, &'static str> {
    if !valid_pinned_executable(executable) {
        return Err("managed guest runtime must name its retained pinned executable");
    }
    let bytes = arguments
        .iter()
        .try_fold(0_usize, |total, argument| total.checked_add(argument.len()));
    if arguments.len() > MAX_ARGUMENTS
        || bytes.is_none_or(|bytes| bytes > MAX_ARGUMENT_BYTES)
        || arguments.iter().any(|argument| argument.contains('\0'))
    {
        return Err("managed guest runtime arguments exceed the bounded argv contract");
    }
    let mut command = vec![
        "/usr/bin/python3".to_owned(),
        "-I".to_owned(),
        "-B".to_owned(),
        "-c".to_owned(),
        LAUNCHER.to_owned(),
        executable.to_owned(),
    ];
    command.extend_from_slice(arguments);
    Ok(command)
}

pub const LAUNCHER: &str = r#"import errno
import fcntl
import hashlib
import os
import stat
import sys

RUNTIME_ROOT = "/run/codewire-runtime/cw"
MAX_BYTES = 256 * 1024 * 1024
MAX_ARGUMENTS = 64
MAX_ARGUMENT_BYTES = 64 * 1024

class Rejected(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise Rejected(reason)

SYSTEM_UID = 0
SYSTEM_GID = 0

def read_only(fd):
    return os.fstatvfs(fd).f_flag & os.ST_RDONLY

def private_directory(fd):
    metadata = os.fstat(fd)
    require(stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == SYSTEM_UID and metadata.st_gid == SYSTEM_GID
            and stat.S_IMODE(metadata.st_mode) == 0o555, "directory")
    require(read_only(fd), "readonly")

def selected_file(fd):
    metadata = os.fstat(fd)
    require(stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == SYSTEM_UID and metadata.st_gid == SYSTEM_GID
            and stat.S_IMODE(metadata.st_mode) == 0o555
            and metadata.st_nlink == 1
            and 4 <= metadata.st_size <= MAX_BYTES, "file")
    require(read_only(fd), "readonly")
    return metadata

def executable_copy():
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    # Request executable memfds explicitly on kernels with memfd_noexec policy.
    # Older kernels reject MFD_EXEC with EINVAL; their original memfd semantics
    # permit execution. Permission failures never fall back.
    try:
        return os.memfd_create("codewire-verified-runtime", flags | 0x0010)
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        return os.memfd_create("codewire-verified-runtime", flags)

def main():
    require(len(sys.argv) >= 2, "arguments")
    executable = sys.argv[1]
    arguments = sys.argv[2:]
    require(len(arguments) <= MAX_ARGUMENTS
            and sum(len(os.fsencode(value)) for value in arguments) <= MAX_ARGUMENT_BYTES,
            "arguments")
    prefix = RUNTIME_ROOT + "/"
    require(executable.startswith(prefix) and executable.endswith("/cw"), "path")
    digest = executable[len(prefix):-3]
    require(len(digest) == 64 and all(value in "0123456789abcdef" for value in digest), "path")
    require(executable == prefix + digest + "/cw", "path")
    require(os.execve in os.supports_fd, "capability")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", directory_flags)
    try:
        components = executable.split("/")[1:]
        for index, component in enumerate(components[:-1]):
            child = os.open(component, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child
            # Global ancestors need not be read-only (for example /run), but
            # every component is opened without following a symlink.
            if index >= len(components) - 3:
                private_directory(directory)
        source = os.open("cw", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory)
    finally:
        os.close(directory)

    sealed = None
    try:
        before = selected_file(source)
        sealed = executable_copy()
        checksum = hashlib.sha256()
        copied = 0
        magic = b""
        while True:
            chunk = os.read(source, min(65536, MAX_BYTES - copied + 1))
            if not chunk:
                break
            copied += len(chunk)
            require(copied <= MAX_BYTES, "size")
            if not magic:
                magic = chunk[:4]
            checksum.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(sealed, view)
                require(written > 0, "copy")
                view = view[written:]
        after = selected_file(source)
        require(copied == before.st_size == after.st_size
                and before.st_mtime_ns == after.st_mtime_ns
                and before.st_ctime_ns == after.st_ctime_ns, "changed")
        require(checksum.hexdigest() == digest, "digest")
        require(magic == b"\x7fELF", "format")
        os.fchmod(sealed, 0o500)
        seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                 | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, seals)
        require(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & seals == seals, "seal")
        os.set_inheritable(sealed, False)
        os.close(source)
        source = None
        # Seal any pre-existing private descriptors too. Stdin is untouched;
        # the managed helper receives exactly the original request bytes.
        for name in os.listdir("/proc/self/fd"):
            descriptor = int(name)
            if descriptor > 2:
                try:
                    os.set_inheritable(descriptor, False)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
        os.execve(sealed, [executable] + arguments, os.environ)
    finally:
        if source is not None:
            os.close(source)
        if sealed is not None:
            os.close(sealed)

try:
    main()
except Rejected as error:
    message = "managed guest runtime verification failed: " + str(error) + "\n"
    try:
        os.write(2, message.encode("ascii"))
    except OSError:
        pass
    os._exit(125)
except BaseException:
    try:
        os.write(2, b"managed guest runtime verification failed: launch\n")
    except OSError:
        pass
    os._exit(125)
"#;
