//! Per-VM confinement primitives for `cw-metal-worker` Cloud Hypervisor VMMs
//! (#8109).
//!
//! Each VMM child runs as its own unprivileged UID/GID inside a dedicated
//! cgroup v2 slice and network namespace, locked down before `exec` with:
//! - cleared capability bounding set, cleared supplementary groups,
//!   `setresgid`/`setresuid` to a unique non-root ID, `PR_SET_DUMPABLE=1`
//!   (preserved/restored so `/proc/self/pagemap` remains readable for
//!   `shared=off` sparse migration), and full capability + `no_new_privs`
//!   lockdown;
//! - a Landlock v3 filesystem domain scoped strictly to that VM's state
//!   directory, its admitted read-only artifacts (kernel, golden snapshot),
//!   its admitted block/overlay disks, `/dev/kvm`, and read-only file access
//!   under `/proc` (no `READ_DIR`) so Cloud Hypervisor's `PageMap::open()`
//!   can read `/proc/self/pagemap` for `shared=off` sparse migration;
//! - the VMM seccomp deny list (`AF_VSOCK`, `AF_PACKET`, mount/namespace,
//!   ptrace, bpf, kexec, modules, swap, SysV IPC).

use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rustix::fs::{Mode, OFlags, open};

use crate::linux::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE, PreparedFilesystemDomain,
    PreparedSyscallFilter, add_opened_rule, add_path_beneath_rule,
    build_pod_runtime_syscall_filter, create_filesystem_ruleset, lock_exec_process_privileges,
};

/// Minimum unprivileged UID/GID permitted for a per-VM VMM process.
/// System accounts and root (`0..1000`) are unconditionally refused.
pub const MIN_UNPRIVILEGED_VMM_ID: u32 = 1_000;

/// Bit 63 in a Linux `/proc/self/pagemap` entry: page is present in RAM.
pub const PAGEMAP_PRESENT_BIT: u64 = 1_u64 << 63;

/// Validated non-root `(uid, gid)` pair assigned exclusively to one VMM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MetalVmmIdentity {
    uid: u32,
    gid: u32,
}

impl MetalVmmIdentity {
    /// Construct a validated unprivileged VMM identity. Refuses root and
    /// reserved system IDs (`< MIN_UNPRIVILEGED_VMM_ID`).
    pub fn new(uid: u32, gid: u32) -> io::Result<Self> {
        if uid < MIN_UNPRIVILEGED_VMM_ID || gid < MIN_UNPRIVILEGED_VMM_ID {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(Self { uid, gid })
    }

    pub const fn uid(self) -> u32 {
        self.uid
    }

    pub const fn gid(self) -> u32 {
        self.gid
    }
}

/// Filesystem paths admitted to a single `cw-metal-worker` VMM process.
#[derive(Clone, Debug)]
pub struct MetalVmmFilesystemSpec {
    /// Per-VM state and socket directory (read/write/create/remove/sock).
    pub vm_state_dir: PathBuf,
    /// The `cloud-hypervisor` binary to execute.
    pub executable: PathBuf,
    /// Read-only files (guest kernel, initrd, golden snapshot RAM/config,
    /// immutable base disk).
    pub read_only_files: Vec<PathBuf>,
    /// Read-write files or block devices owned exclusively by this VM.
    pub read_write_files: Vec<PathBuf>,
    /// Whether `/dev/kvm` is admitted (`true` for real KVM VMs; `false` in
    /// unit tests without `/dev/kvm`).
    pub allow_kvm: bool,
    /// Whether `/dev/net/tun` is admitted.
    pub allow_tun: bool,
}

/// Process-wide cache of static `O_PATH | O_CLOEXEC | O_NOFOLLOW` descriptors
/// shared across every `prepare_metal_vmm_filesystem_domain` call so VM launch
/// avoids re-opening ~10 static system paths on every spawn.
struct StaticLandlockFds {
    dev_kvm: Option<OwnedFd>,
    dev_tun: Option<OwnedFd>,
    library_dirs: Vec<OwnedFd>,
    ld_so_cache: Option<OwnedFd>,
    dev_null: Option<OwnedFd>,
    proc_dir: Option<OwnedFd>,
}

fn static_landlock_fds() -> &'static StaticLandlockFds {
    static CACHE: OnceLock<StaticLandlockFds> = OnceLock::new();
    CACHE.get_or_init(|| {
        let file_flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let dir_flags = file_flags | OFlags::DIRECTORY;

        let dev_kvm = open("/dev/kvm", file_flags, Mode::empty()).ok();
        let dev_tun = open("/dev/net/tun", file_flags, Mode::empty()).ok();
        let mut library_dirs = Vec::with_capacity(4);
        for libraries in ["/usr/lib", "/usr/lib64", "/lib", "/lib64"] {
            if let Ok(fd) = open(libraries, dir_flags, Mode::empty()) {
                library_dirs.push(fd);
            }
        }
        let ld_so_cache = open("/etc/ld.so.cache", file_flags, Mode::empty()).ok();
        let dev_null = open("/dev/null", file_flags, Mode::empty()).ok();
        let proc_dir = open("/proc", dir_flags, Mode::empty()).ok();

        StaticLandlockFds {
            dev_kvm,
            dev_tun,
            library_dirs,
            ld_so_cache,
            dev_null,
            proc_dir,
        }
    })
}

/// Build the Landlock v3 filesystem domain for a single `cw-metal-worker` VMM
/// before `fork`. The child calls [`PreparedFilesystemDomain::restrict_self`]
/// in `pre_exec`.
///
/// Read-only file access on `/proc` (without `READ_DIR` or `WRITE_FILE`) is
/// intentionally included so the child's `PageMap::open()` can open
/// `/proc/self/pagemap` after `fork+exec` for `shared=off` sparse migration,
/// while directory enumeration of `/proc` is denied and per-VM unique UID/GID
/// DAC + seccomp (`ptrace`/`process_vm_*` denied) prevent cross-VM
/// `/proc/<other_pid>` reads (with `PR_SET_DUMPABLE=1` kept for self-pagemap).
pub fn prepare_metal_vmm_filesystem_domain(
    spec: &MetalVmmFilesystemSpec,
) -> io::Result<PreparedFilesystemDomain> {
    let ruleset = create_filesystem_ruleset()?;
    let file_flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let dir_flags = file_flags | OFlags::DIRECTORY;
    let cached = static_landlock_fds();

    let vm_dir = open(&spec.vm_state_dir, dir_flags, Mode::empty())?;
    add_path_beneath_rule(
        &ruleset,
        vm_dir.as_raw_fd(),
        LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_REFER
            | LANDLOCK_ACCESS_FS_TRUNCATE,
    )?;

    add_opened_rule(
        &ruleset,
        &spec.executable,
        file_flags,
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE,
    )?;

    for path in &spec.read_only_files {
        add_opened_rule(&ruleset, path, file_flags, LANDLOCK_ACCESS_FS_READ_FILE)?;
    }

    for path in &spec.read_write_files {
        add_opened_rule(
            &ruleset,
            path,
            file_flags,
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_TRUNCATE,
        )?;
    }

    if spec.allow_kvm {
        if let Some(fd) = &cached.dev_kvm {
            add_path_beneath_rule(
                &ruleset,
                fd.as_raw_fd(),
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            )?;
        } else {
            add_opened_rule(
                &ruleset,
                Path::new("/dev/kvm"),
                file_flags,
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            )?;
        }
    }

    if spec.allow_tun {
        if let Some(fd) = &cached.dev_tun {
            add_path_beneath_rule(
                &ruleset,
                fd.as_raw_fd(),
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            )?;
        } else {
            add_opened_rule(
                &ruleset,
                Path::new("/dev/net/tun"),
                file_flags,
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            )?;
        }
    }

    for fd in &cached.library_dirs {
        add_path_beneath_rule(
            &ruleset,
            fd.as_raw_fd(),
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE,
        )?;
    }

    if let Some(fd) = &cached.ld_so_cache {
        add_path_beneath_rule(&ruleset, fd.as_raw_fd(), LANDLOCK_ACCESS_FS_READ_FILE)?;
    }

    if let Some(fd) = &cached.dev_null {
        add_path_beneath_rule(
            &ruleset,
            fd.as_raw_fd(),
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        )?;
    } else {
        add_opened_rule(
            &ruleset,
            Path::new("/dev/null"),
            file_flags,
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        )?;
    }

    // Read-only file access under `/proc` (no `READ_DIR`) permits the child to
    // open `/proc/self/pagemap` across `fork+exec` for `shared=off` sparse
    // migration while denying `/proc` enumeration.
    if let Some(fd) = &cached.proc_dir {
        add_path_beneath_rule(&ruleset, fd.as_raw_fd(), LANDLOCK_ACCESS_FS_READ_FILE)?;
    } else {
        add_opened_rule(
            &ruleset,
            Path::new("/proc"),
            dir_flags,
            LANDLOCK_ACCESS_FS_READ_FILE,
        )?;
    }

    Ok(PreparedFilesystemDomain::from_ruleset(ruleset))
}

/// Build the per-VM VMM seccomp filter before `fork`.
///
/// Denies mount/namespace/module/ptrace/bpf/kexec/swap/SysV IPC plus
/// `socket(AF_VSOCK, ...)` and `socket(AF_PACKET, ...)`, while permitting
/// `pread64` (for `/proc/self/pagemap`), `io_uring_*`, KVM `ioctl`, and
/// `AF_UNIX` hybrid-vsock. The compiled BPF bytecode is cached process-wide in
/// a [`OnceLock`] so every VMM spawn skips filter construction.
pub fn prepare_metal_vmm_syscall_filter() -> PreparedSyscallFilter {
    static FILTER: OnceLock<Vec<libc::sock_filter>> = OnceLock::new();
    let bytecode = FILTER.get_or_init(build_pod_runtime_syscall_filter);
    PreparedSyscallFilter::from_raw(bytecode.clone())
}

/// Drop the calling process to `identity` and permanently lock privileges.
///
/// Makes only async-signal-safe syscalls with no heap allocation, so it is
/// safe to call between `fork` and `exec`. If the process is already running
/// with `identity` (e.g. unprivileged tests), verifies all three real,
/// effective, and saved UID/GIDs match before locking privileges.
pub fn drop_to_unprivileged_identity(identity: MetalVmmIdentity) -> io::Result<()> {
    let target_uid = identity.uid();
    let target_gid = identity.gid();

    // SAFETY: `geteuid` takes no arguments and cannot fail.
    let current_euid = unsafe { libc::geteuid() };
    if current_euid == 0 {
        // Drop the capability bounding set while `CAP_SETPCAP` is still held
        // (before `setresuid` clears effective/permitted capabilities).
        for capability in 0..=63_u64 {
            // SAFETY: `PR_CAPBSET_READ` takes a capability number and no pointer.
            match unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) } {
                0 => {}
                1 => {
                    // SAFETY: `PR_CAPBSET_DROP` takes a capability number and no pointer.
                    if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) } == -1 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() == Some(libc::EPERM) {
                            break;
                        }
                        return Err(error);
                    }
                }
                _ => break,
            }
        }
        // SAFETY: clearing supplementary groups with count 0 and a null pointer
        // is documented by `setgroups(2)` and reads no memory.
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `setresgid` and `setresuid` take integer IDs only.
        if unsafe { libc::setresgid(target_gid, target_gid, target_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `setresuid` takes integer IDs only.
        if unsafe { libc::setresuid(target_uid, target_uid, target_uid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Dropping from root resets `dumpable` to `/proc/sys/fs/suid_dumpable`
        // (commonly `0` on hardened kernels), which would block opening
        // `/proc/self/pagemap`. Restore `1` for this unique unprivileged UID
        // so `PageMap::open()` works while cross-UID isolation holds.
        // SAFETY: `PR_SET_DUMPABLE` takes integer arguments and no pointer.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }

    let mut ruid: libc::uid_t = 0;
    let mut euid: libc::uid_t = 0;
    let mut suid: libc::uid_t = 0;
    // SAFETY: all three pointers refer to live local `uid_t` variables.
    if unsafe { libc::getresuid(&raw mut ruid, &raw mut euid, &raw mut suid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rgid: libc::gid_t = 0;
    let mut egid: libc::gid_t = 0;
    let mut sgid: libc::gid_t = 0;
    // SAFETY: all three pointers refer to live local `gid_t` variables.
    if unsafe { libc::getresgid(&raw mut rgid, &raw mut egid, &raw mut sgid) } != 0 {
        return Err(io::Error::last_os_error());
    }

    if ruid != target_uid
        || euid != target_uid
        || suid != target_uid
        || rgid != target_gid
        || egid != target_gid
        || sgid != target_gid
        || euid == 0
        || egid == 0
    {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }

    // Keep `PR_SET_DUMPABLE` at its default (`1`): setting `PR_SET_DUMPABLE=0`
    // causes Linux's `mm_access(PTRACE_MODE_READ_FSCREDS)` to refuse even the
    // VMM's own `/proc/self/pagemap` with `EACCES` once capabilities are
    // dropped, which would silently disable `shared=off` sparse migration.
    // Cross-VM `/proc` isolation is enforced by the unique per-VM UID/GID,
    // Landlock (no `READ_DIR` on `/proc`), and seccomp (`ptrace`/`process_vm_*`
    // denied).
    lock_exec_process_privileges()
}

/// Verify that `/proc/self/pagemap` is readable under the current process's
/// UID, Landlock, and seccomp confinement and reports `PAGEMAP_PRESENT_BIT`
/// for a freshly touched anonymous `MAP_PRIVATE` page.
///
/// Returns the raw 64-bit pagemap entry (with PFN zeroed by the kernel for
/// unprivileged readers, while `PRESENT` / `SWAPPED` bits remain valid).
pub fn verify_pagemap_present_bit() -> io::Result<u64> {
    // SAFETY: `_SC_PAGESIZE` is a standard `sysconf` key and takes no pointer.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = usize::try_from(page_size)
        .ok()
        .filter(|&size| size > 0)
        .ok_or_else(|| io::Error::other("invalid host page size"))?;

    // Allocate one anonymous private page and fault it into RAM so its
    // pagemap entry must carry `PAGEMAP_PRESENT_BIT`.
    let mut page = vec![0_u8; page_size * 2];
    let raw_addr = page.as_ptr() as usize;
    let aligned_offset = (page_size - (raw_addr % page_size)) % page_size;
    page[aligned_offset] = 0xA5;
    let page_addr = raw_addr + aligned_offset;

    let pagemap = std::fs::File::open("/proc/self/pagemap")?;
    let vpn = u64::try_from(page_addr / page_size)
        .map_err(|_| io::Error::other("virtual page number overflow"))?;
    let offset = vpn
        .checked_mul(8)
        .ok_or_else(|| io::Error::other("pagemap byte offset overflow"))?;
    let mut entry_bytes = [0_u8; 8];
    pagemap.read_exact_at(&mut entry_bytes, offset)?;
    // Keep `page` live across the pagemap read so the mapping stays resident.
    std::hint::black_box(&page[aligned_offset]);

    let entry = u64::from_ne_bytes(entry_bytes);
    if entry & PAGEMAP_PRESENT_BIT == 0 {
        return Err(io::Error::other(format!(
            "/proc/self/pagemap entry {entry:#018x} missing PRESENT bit"
        )));
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const SUBPROCESS_ENV: &str = "CODEWIRE_CONFINEMENT_TEST_METAL_VMM";
    const SUBPROCESS_DIR_ENV: &str = "CODEWIRE_CONFINEMENT_TEST_METAL_VMM_DIR";

    #[test]
    fn metal_vmm_identity_rejects_root_and_system_ids() {
        assert_eq!(
            MetalVmmIdentity::new(0, 200_000)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            MetalVmmIdentity::new(200_000, 0)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            MetalVmmIdentity::new(999, 200_000)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        let ok = MetalVmmIdentity::new(200_001, 200_001).expect("valid unprivileged id");
        assert_eq!(ok.uid(), 200_001);
        assert_eq!(ok.gid(), 200_001);
    }

    #[test]
    fn metal_vmm_confinement_allows_pagemap_and_blocks_sibling_and_proc_listing() {
        if let Some(base_dir) = std::env::var_os(SUBPROCESS_DIR_ENV) {
            assert!(std::env::var_os(SUBPROCESS_ENV).is_some());
            let base = PathBuf::from(base_dir);
            let vm_dir = base.join("vm-a");
            let sibling_secret = base.join("vm-b").join("secret.txt");
            let ro_kernel = base.join("vmlinux");
            let exe = std::env::current_exe().expect("current exe");

            let spec = MetalVmmFilesystemSpec {
                vm_state_dir: vm_dir.clone(),
                executable: exe,
                read_only_files: vec![ro_kernel.clone()],
                read_write_files: vec![],
                allow_kvm: false,
                allow_tun: false,
            };
            let fs_domain =
                prepare_metal_vmm_filesystem_domain(&spec).expect("prepare Landlock domain");
            let mut seccomp = prepare_metal_vmm_syscall_filter();

            // SAFETY: `getuid`/`getgid` take no arguments and cannot fail.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            // When the test runner executes as root (e.g. in CI containers),
            // drop to a dedicated unprivileged UID/GID (`200_001:200_001`) so
            // the real root -> non-root drop path is exercised.
            let (target_uid, target_gid) = if uid == 0 || gid == 0 {
                (200_001, 200_001)
            } else {
                (uid, gid)
            };
            let identity =
                MetalVmmIdentity::new(target_uid, target_gid).expect("valid unprivileged id");
            drop_to_unprivileged_identity(identity).expect("lock non-root identity");
            // SAFETY: `geteuid` takes no arguments and cannot fail.
            assert_eq!(unsafe { libc::geteuid() }, target_uid);
            // SAFETY: `getegid` takes no arguments and cannot fail.
            assert_eq!(unsafe { libc::getegid() }, target_gid);
            fs_domain.restrict_self().expect("enforce Landlock");
            seccomp.install().expect("install seccomp");

            // 1. `/proc/self/pagemap` MUST remain readable with valid PRESENT bit.
            let entry = verify_pagemap_present_bit().expect("pagemap must work under confinement");
            assert_ne!(entry & PAGEMAP_PRESENT_BIT, 0);

            // 2. Own VM state dir is read-write, but symlink creation is denied.
            let state_file = vm_dir.join("ch.sock");
            fs::write(&state_file, b"ok").expect("write inside own vm_state_dir");
            assert_eq!(fs::read(&state_file).expect("read own state"), b"ok");
            let sym_err = std::os::unix::fs::symlink(&sibling_secret, vm_dir.join("escape.sock"))
                .unwrap_err();
            assert_eq!(sym_err.raw_os_error(), Some(libc::EACCES));

            // 3. Admitted read-only artifact is readable, not writable.
            assert_eq!(
                fs::read(&ro_kernel).expect("read admitted ro file"),
                b"kernel"
            );
            let write_ro_err = fs::write(&ro_kernel, b"mutated").unwrap_err();
            assert_eq!(write_ro_err.raw_os_error(), Some(libc::EACCES));

            // 4. Sibling VM directory is denied.
            let sibling_err = fs::read(&sibling_secret).unwrap_err();
            assert_eq!(sibling_err.raw_os_error(), Some(libc::EACCES));

            // 5. Unadmitted host files and `/proc` directory listing are denied.
            let passwd_err = fs::read("/etc/passwd").unwrap_err();
            assert_eq!(passwd_err.raw_os_error(), Some(libc::EACCES));
            let proc_list_err = fs::read_dir("/proc").unwrap_err();
            assert_eq!(proc_list_err.raw_os_error(), Some(libc::EACCES));

            // 6. Seccomp denies `AF_VSOCK`, `AF_PACKET`, and `unshare`.
            for domain in [libc::AF_VSOCK, libc::AF_PACKET] {
                // SAFETY: `socket` takes integer arguments only.
                let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
                assert_eq!(fd, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
            // SAFETY: `unshare` takes an integer flag word only.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWUSER) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            return;
        }

        let unique = format!(
            "cw-metal-vmm-conf-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        let vm_a = base.join("vm-a");
        let vm_b = base.join("vm-b");
        fs::create_dir_all(&vm_a).expect("create vm-a");
        fs::create_dir_all(&vm_b).expect("create vm-b");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).expect("chmod base");
        fs::set_permissions(&vm_a, fs::Permissions::from_mode(0o755)).expect("chmod vm-a");
        fs::set_permissions(&vm_b, fs::Permissions::from_mode(0o755)).expect("chmod vm-b");
        fs::write(vm_b.join("secret.txt"), b"sibling-secret").expect("write sibling secret");
        fs::set_permissions(vm_b.join("secret.txt"), fs::Permissions::from_mode(0o644))
            .expect("chmod sibling secret");
        fs::write(base.join("vmlinux"), b"kernel").expect("write ro kernel");
        fs::set_permissions(base.join("vmlinux"), fs::Permissions::from_mode(0o644))
            .expect("chmod kernel");
        // When running as root (CI), chown `vm-a` to `200_001:200_001` so the
        // dropped unprivileged child can create/write files inside its own dir.
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            let c_vm_a = std::ffi::CString::new(vm_a.to_string_lossy().as_bytes())
                .expect("vm_a path has no NUL");
            // SAFETY: `c_vm_a` is a valid NUL-terminated path owned by this scope.
            let chown_rc = unsafe { libc::chown(c_vm_a.as_ptr(), 200_001, 200_001) };
            assert_eq!(
                chown_rc,
                0,
                "chown vm-a failed: {}",
                io::Error::last_os_error()
            );
        }

        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("metal_vmm::tests::metal_vmm_confinement_allows_pagemap_and_blocks_sibling_and_proc_listing")
            .arg("--nocapture")
            .env(SUBPROCESS_ENV, "1")
            .env(SUBPROCESS_DIR_ENV, &base)
            .output()
            .expect("spawn metal_vmm confinement subprocess");

        let _ = fs::remove_dir_all(&base);
        assert!(
            output.status.success(),
            "subprocess failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn seccomp_filter_cached_and_fast_paths_hot_vmm_syscalls() {
        let a = build_pod_runtime_syscall_filter();
        let b = build_pod_runtime_syscall_filter();
        assert_eq!(a.len(), b.len());
        // The first 12 instructions (right after arch + x32 checks) must include
        // early-allow jumps for SYS_ioctl, SYS_io_uring_enter, and SYS_futex.
        let head = &a[..12.min(a.len())];
        assert!(head.iter().any(|i| i.k == libc::SYS_ioctl as u32));
        assert!(head.iter().any(|i| i.k == libc::SYS_io_uring_enter as u32));
        assert!(head.iter().any(|i| i.k == libc::SYS_futex as u32));
        // Calling the cached constructor twice succeeds without error.
        let _f1 = prepare_metal_vmm_syscall_filter();
        let _f2 = prepare_metal_vmm_syscall_filter();
    }
}
