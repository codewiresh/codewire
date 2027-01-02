//! Internal PID 1 (`cw-holder-init`) ↔ PID 2 (`cw-metal-holder`) FDSTORE,
//! VM registry snapshot, and hot-swap control protocol (#8109).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::protocol::{FdDescriptor, VmRole};

/// Environment variable carrying the inherited `holder.sock` listening FD.
pub const ENV_INHERITED_LISTENER_FD: &str = "CW_HOLDER_INHERITED_LISTENER_FD";

/// Environment variable carrying the inherited VM registry state FD (`memfd`).
pub const ENV_INHERITED_STATE_FD: &str = "CW_HOLDER_INHERITED_STATE_FD";

/// Environment variable carrying the PID 1 ↔ PID 2 `AF_UNIX` control socket FD.
pub const ENV_INIT_CONTROL_FD: &str = "CW_HOLDER_INIT_CONTROL_FD";

/// Environment variable carrying PID 1 (`cw-holder-init`)'s PID.
pub const ENV_INIT_PID: &str = "CW_HOLDER_INIT_PID";

/// Environment variable carrying the SHA-256 hex digest of the running PID 2 binary.
pub const ENV_BINARY_SHA256: &str = "CW_HOLDER_BINARY_SHA256";

/// Environment variable carrying the optional read-only Ed25519 verifying key path.
pub const ENV_RELEASE_PUBKEY_FILE: &str = "CW_HOLDER_RELEASE_PUBKEY_FILE";

/// Environment variable carrying the optional allowed `runtime-cache/` root path.
pub const ENV_RUNTIME_CACHE_DIR: &str = "CW_HOLDER_RUNTIME_CACHE_DIR";

/// Current schema version for [`HolderStateSnapshot`].
pub const STATE_SNAPSHOT_VERSION: u32 = 1;

/// Default timeout PID 1 waits for a newly spawned PID 2 to send `Ready`.
pub const DEFAULT_READY_TIMEOUT_MS: u64 = 5_000;

/// Default post-READY stability window (ms): if a newly hot-swapped PID 2
/// crashes within this window, PID 1 automatically rolls back to the previous
/// known-good binary.
pub const DEFAULT_ROLLBACK_WINDOW_MS: u64 = 10_000;

/// Serializable snapshot of live VM registry metadata stored in PID 1's
/// `state_fd` (`memfd`) across PID 2 hot-swaps and crash recoveries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderStateSnapshot {
    pub version: u32,
    pub next_vm_seq: u64,
    #[serde(default)]
    pub vms: Vec<PersistedVmRecord>,
    /// Active in-place VMM upgrade cgroup-headroom leases preserved across
    /// unplanned PID 2 crashes so a restarted holder restores baseline cgroup
    /// limits on Commit, Rollback, or lease expiration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vmm_upgrades: Vec<PersistedVmmUpgradeLease>,
}

/// Serializable metadata for one active in-place VMM upgrade cgroup-headroom
/// lease held by `cw-metal-holder`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedVmmUpgradeLease {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_memory_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_memory_high_bytes: Option<u64>,
    /// Remaining lease duration (ms) at snapshot time, bounded to
    /// `MAX_VMM_UPGRADE_LEASE_MS`.
    pub remaining_ms: u64,
}

/// Serializable metadata for one live held VM, excluding OS-owned handles
/// (which are restored via `pidfd_open` and PID 1's `FDSTORE`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedVmRecord {
    pub vm_id: String,
    pub holder_vm_token: String,
    pub role: VmRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    pub supervisor_pid: u32,
    pub supervisor_start_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_udp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_api_socket_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_disk_build_id: Option<String>,
    /// True once `TeardownVm` (or post-exit cgroup teardown) has started so an
    /// unplanned PID 2 crash mid-teardown never orphans live VMs or lets a
    /// worker retry observe premature `NotFound` before teardown finishes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tearing_down: bool,
}

/// Messages sent from PID 2 (`cw-metal-holder`) to PID 1 (`cw-holder-init`)
/// over the internal `control_fd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum HolderToInit {
    /// Sent once PID 2 has restored state/FDSTORE and registered `holder.sock`.
    Ready { pid: u32, binary_sha256: String },
    /// Atomically replace PID 1's active VM registry snapshot with a newly
    /// created, sealed `memfd` passed via `SCM_RIGHTS` (1 fd).
    UpdateStateSnapshot,
    /// Persist or replace a VM's retained FDs (`SCM_RIGHTS` in 1:1 `fds` order).
    StoreVmFds {
        vm_id: String,
        fds: Vec<FdDescriptor>,
    },
    /// Drop all FDSTORE entries belonging to a torn-down or exited VM.
    RemoveVmFds { vm_id: String },
    /// Initiate a verified PID 2 hot-swap; carries 2 sealed `memfd`s via
    /// `SCM_RIGHTS`: `[candidate_binary_memfd, state_snapshot_memfd]`.
    BeginHotSwap {
        binary_sha256: String,
        signature_hex: String,
    },
}

/// Return `true` when `key` is a safe parent Pod environment variable that
/// `cw-holder-init` should preserve when spawning PID 2 `cw-metal-holder`.
///
/// Preserves all `CW_METAL_*` runtime configuration (including
/// `CW_METAL_NET_EGRESS_IFACE`) and standard non-security-sensitive runtime
/// variables while excluding `CW_HOLDER_*` (set authoritatively by PID 1),
/// dynamic loader hooks (`LD_*`), and arbitrary Pod secrets.
pub fn is_preserved_holder_env_key(key: &str) -> bool {
    if key.is_empty() || key.contains('\0') || key.starts_with("CW_HOLDER_") {
        return false;
    }
    key.starts_with("CW_METAL_")
        || matches!(
            key,
            "PATH" | "TZ" | "LANG" | "LC_ALL" | "RUST_LOG" | "RUST_BACKTRACE"
        )
}

/// Filter and deterministically sort parent Pod environment variables to
/// forward from `cw-holder-init` into PID 2 `cw-metal-holder`.
pub fn collect_preserved_holder_env<I>(parent_env: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut kept: Vec<(String, String)> = parent_env
        .into_iter()
        .filter(|(k, v)| is_preserved_holder_env_key(k) && !v.contains('\0'))
        .collect();
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    kept.dedup_by(|a, b| a.0 == b.0);
    kept
}

/// Messages sent from PID 1 (`cw-holder-init`) to PID 2 (`cw-metal-holder`)
/// over the internal `control_fd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum InitToHolder {
    /// Replay one VM's FDSTORE descriptors (`SCM_RIGHTS` in 1:1 `fds` order)
    /// during startup restoration.
    RestoreVmFds {
        vm_id: String,
        fds: Vec<FdDescriptor>,
    },
    /// Signals that all FDSTORE entries have been replayed to the new PID 2.
    RestoreComplete,
    /// New PID 2 verified and completed `Ready`; old PID 2 must reply to its
    /// caller, drain gracefully without killing VMs, and exit 0.
    SwapCommitted {
        new_pid: u32,
        binary_sha256: String,
        cutover_ms: u64,
    },
    /// Candidate binary failed seal, SHA-256, or Ed25519 verification.
    SwapRejected { reason: String },
    /// New PID 2 crashed or timed out before `Ready`; PID 1 rolled back.
    SwapRolledBack { reason: String },
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

    use rustix::fs::{MemfdFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};

    use super::{
        ENV_BINARY_SHA256, ENV_INHERITED_LISTENER_FD, ENV_INHERITED_STATE_FD, ENV_INIT_CONTROL_FD,
        ENV_INIT_PID, HolderStateSnapshot, HolderToInit, InitToHolder, STATE_SNAPSHOT_VERSION,
    };
    use crate::error::HolderError;
    use crate::hotswap::linux::REQUIRED_MEMFD_SEALS;
    use crate::protocol::MAX_MESSAGE_BYTES;
    use crate::wire::linux as wire_linux;

    /// Inherited descriptors discovered from environment variables when
    /// `cw-metal-holder` is launched by `cw-holder-init`.
    #[derive(Debug)]
    pub struct InheritedInitFds {
        pub listener_fd: OwnedFd,
        pub state_fd: OwnedFd,
        pub control_fd: OwnedFd,
        pub init_pid: u32,
        pub binary_sha256: String,
    }

    fn create_data_sealable_memfd() -> Result<OwnedFd, HolderError> {
        let base_flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        match memfd_create(c"cw-holder-state", base_flags | MemfdFlags::NOEXEC_SEAL) {
            Ok(fd) => Ok(fd),
            Err(rustix::io::Errno::INVAL) => memfd_create(c"cw-holder-state", base_flags)
                .map_err(|err| HolderError::Io(io::Error::from(err))),
            Err(err) => Err(HolderError::Io(io::Error::from(err))),
        }
    }

    /// Create an empty, immutable (sealed) anonymous `memfd` for initial
    /// startup before any VMs exist.
    pub fn create_state_memfd() -> Result<OwnedFd, HolderError> {
        let memfd = create_data_sealable_memfd()?;
        fcntl_add_seals(&memfd, REQUIRED_MEMFD_SEALS)
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        Ok(memfd)
    }

    /// Serialize `snapshot` into a brand-new, sealed immutable `memfd` so an
    /// active `state_fd` is never truncated or overwritten in place.
    pub fn create_sealed_state_snapshot_memfd(
        snapshot: &HolderStateSnapshot,
    ) -> Result<OwnedFd, HolderError> {
        if snapshot.version != STATE_SNAPSHOT_VERSION {
            return Err(HolderError::Protocol(format!(
                "refusing to serialize unsupported state snapshot version {} (expected {STATE_SNAPSHOT_VERSION})",
                snapshot.version
            )));
        }
        let bytes =
            serde_json::to_vec(snapshot).map_err(|err| HolderError::Protocol(err.to_string()))?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(HolderError::MessageTooLarge {
                len: bytes.len(),
                max: MAX_MESSAGE_BYTES,
            });
        }
        let memfd = create_data_sealable_memfd()?;
        let raw_fd = memfd.as_raw_fd();
        let mut written = 0_usize;
        while written < bytes.len() {
            // SAFETY: `bytes[written..]` is valid readable memory and `raw_fd` is valid.
            let n = unsafe {
                libc::write(
                    raw_fd,
                    bytes[written..].as_ptr().cast::<libc::c_void>(),
                    bytes.len() - written,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(HolderError::Io(err));
            }
            let count = usize::try_from(n).unwrap_or(0);
            if count == 0 {
                return Err(HolderError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write to state snapshot memfd",
                )));
            }
            written += count;
        }
        // SAFETY: `lseek` rewinds our newly created memfd to offset 0 before sealing.
        if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        fcntl_add_seals(&memfd, REQUIRED_MEMFD_SEALS)
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        Ok(memfd)
    }

    /// Verify that `state_fd` carries [`REQUIRED_MEMFD_SEALS`] and decodes cleanly
    /// as a valid [`HolderStateSnapshot`] (or empty initial memfd).
    pub fn validate_sealed_state_snapshot(
        state_fd: BorrowedFd<'_>,
    ) -> Result<Option<HolderStateSnapshot>, HolderError> {
        let seals = fcntl_get_seals(state_fd).map_err(|err| {
            HolderError::Protocol(format!(
                "state_fd is not a sealable memfd: {}",
                io::Error::from(err)
            ))
        })?;
        if !seals.contains(REQUIRED_MEMFD_SEALS) {
            return Err(HolderError::Protocol(format!(
                "state_fd missing required seals (got {seals:?})"
            )));
        }
        read_state_snapshot(state_fd)
    }

    /// Read and deserialize [`HolderStateSnapshot`] from offset 0 of `state_fd`
    /// using `pread` so shared open-file-description offsets are never mutated.
    /// Returns `Ok(None)` when `state_fd` is empty (fresh startup), and rejects
    /// unsupported `snapshot.version` values fail-closed.
    pub fn read_state_snapshot(
        state_fd: BorrowedFd<'_>,
    ) -> Result<Option<HolderStateSnapshot>, HolderError> {
        let raw_fd = state_fd.as_raw_fd();
        let mut out = Vec::new();
        let mut buf = [0_u8; 8192];
        let mut offset: libc::off_t = 0;
        loop {
            // SAFETY: `buf` is valid writable memory and `raw_fd` is a valid borrowed fd.
            let n = unsafe {
                libc::pread(
                    raw_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    offset,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(HolderError::Io(err));
            }
            if n == 0 {
                break;
            }
            let count = usize::try_from(n).unwrap_or(0);
            if out.len().saturating_add(count) > MAX_MESSAGE_BYTES {
                return Err(HolderError::MessageTooLarge {
                    len: out.len().saturating_add(count),
                    max: MAX_MESSAGE_BYTES,
                });
            }
            out.extend_from_slice(&buf[..count]);
            let delta = libc::off_t::try_from(count)
                .map_err(|_| HolderError::Protocol("state snapshot offset overflow".to_owned()))?;
            offset = offset.checked_add(delta).ok_or_else(|| {
                HolderError::Protocol("state snapshot offset overflow".to_owned())
            })?;
        }
        if out.is_empty() {
            return Ok(None);
        }
        let snapshot: HolderStateSnapshot = serde_json::from_slice(&out)
            .map_err(|err| HolderError::Protocol(format!("decode state snapshot: {err}")))?;
        if snapshot.version != STATE_SNAPSHOT_VERSION {
            return Err(HolderError::Protocol(format!(
                "unsupported state snapshot version {} (expected {STATE_SNAPSHOT_VERSION})",
                snapshot.version
            )));
        }
        Ok(Some(snapshot))
    }

    /// Parse inherited `cw-holder-init` file descriptors from environment
    /// variables, marking each `O_CLOEXEC` immediately so VM children never
    /// inherit them. Returns `Ok(None)` when running standalone without PID 1.
    pub fn take_inherited_init_fds() -> Result<Option<InheritedInitFds>, HolderError> {
        let Ok(control_raw) = std::env::var(ENV_INIT_CONTROL_FD) else {
            return Ok(None);
        };
        let listener_raw = std::env::var(ENV_INHERITED_LISTENER_FD).map_err(|_| {
            HolderError::Protocol(format!("missing {ENV_INHERITED_LISTENER_FD} env var"))
        })?;
        let state_raw = std::env::var(ENV_INHERITED_STATE_FD).map_err(|_| {
            HolderError::Protocol(format!("missing {ENV_INHERITED_STATE_FD} env var"))
        })?;
        let init_pid = std::env::var(ENV_INIT_PID)
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1);
        let binary_sha256 = std::env::var(ENV_BINARY_SHA256).unwrap_or_default();

        let listener_fd = adopt_inherited_fd(&listener_raw, ENV_INHERITED_LISTENER_FD)?;
        let state_fd = adopt_inherited_fd(&state_raw, ENV_INHERITED_STATE_FD)?;
        let control_fd = adopt_inherited_fd(&control_raw, ENV_INIT_CONTROL_FD)?;

        Ok(Some(InheritedInitFds {
            listener_fd,
            state_fd,
            control_fd,
            init_pid,
            binary_sha256,
        }))
    }

    fn adopt_inherited_fd(raw_str: &str, name: &str) -> Result<OwnedFd, HolderError> {
        let fd: RawFd = raw_str
            .parse::<RawFd>()
            .map_err(|err| HolderError::Protocol(format!("invalid {name} ({raw_str:?}): {err}")))?;
        if fd < 3 {
            return Err(HolderError::Protocol(format!(
                "refusing stdio fd {fd} for {name}"
            )));
        }
        // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` sets CLOEXEC on the inherited fd
        // and verifies it is open (returns EBADF otherwise).
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `fd` was passed exclusively to this process by `cw-holder-init`
        // and verified open above; taking ownership once is sound.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Send a [`HolderToInit`] frame with optional `SCM_RIGHTS` descriptors.
    pub fn send_to_init(
        control_fd: BorrowedFd<'_>,
        msg: &HolderToInit,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), HolderError> {
        let payload =
            serde_json::to_vec(msg).map_err(|err| HolderError::Protocol(err.to_string()))?;
        wire_linux::send_frame_with_fds(control_fd, &payload, fds)
    }

    /// Receive a [`HolderToInit`] frame with accompanying `SCM_RIGHTS` descriptors.
    pub fn recv_from_holder(
        control_fd: BorrowedFd<'_>,
    ) -> Result<Option<(HolderToInit, Vec<OwnedFd>)>, HolderError> {
        let Some((payload, fds)) = wire_linux::recv_frame_with_fds(control_fd)? else {
            return Ok(None);
        };
        let msg: HolderToInit = serde_json::from_slice(&payload)
            .map_err(|err| HolderError::Protocol(format!("decode HolderToInit: {err}")))?;
        Ok(Some((msg, fds)))
    }

    /// Send an [`InitToHolder`] frame with optional `SCM_RIGHTS` descriptors.
    pub fn send_to_holder(
        control_fd: BorrowedFd<'_>,
        msg: &InitToHolder,
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), HolderError> {
        let payload =
            serde_json::to_vec(msg).map_err(|err| HolderError::Protocol(err.to_string()))?;
        wire_linux::send_frame_with_fds(control_fd, &payload, fds)
    }

    /// Receive an [`InitToHolder`] frame with accompanying `SCM_RIGHTS` descriptors.
    pub fn recv_from_init(
        control_fd: BorrowedFd<'_>,
    ) -> Result<Option<(InitToHolder, Vec<OwnedFd>)>, HolderError> {
        let Some((payload, fds)) = wire_linux::recv_frame_with_fds(control_fd)? else {
            return Ok(None);
        };
        let msg: InitToHolder = serde_json::from_slice(&payload)
            .map_err(|err| HolderError::Protocol(format!("decode InitToHolder: {err}")))?;
        Ok(Some((msg, fds)))
    }

    /// Fork and `execveat(binary_fd, "", argv, envp, AT_EMPTY_PATH)` a new PID 2
    /// `cw-metal-holder`, clearing `FD_CLOEXEC` **only** on `inherit_fds` and
    /// keeping every other descriptor `O_CLOEXEC`.
    ///
    /// Must be called from a single-threaded supervisor (`cw-holder-init`).
    pub fn spawn_via_execveat(
        binary_fd: BorrowedFd<'_>,
        argv: &[String],
        env: &[(String, String)],
        inherit_fds: &[RawFd],
    ) -> Result<u32, HolderError> {
        // Pre-allocate all CStrings and pointer arrays in the parent before
        // `fork()` so the child performs zero heap allocations.
        let argv_c: Vec<CString> = argv
            .iter()
            .map(|s| {
                CString::new(s.as_str()).map_err(|err| {
                    HolderError::InvalidRequest(format!("argv contains NUL byte: {err}"))
                })
            })
            .collect::<Result<_, _>>()?;
        let env_c: Vec<CString> = env
            .iter()
            .map(|(k, v)| {
                CString::new(format!("{k}={v}")).map_err(|err| {
                    HolderError::InvalidRequest(format!("env contains NUL byte: {err}"))
                })
            })
            .collect::<Result<_, _>>()?;

        let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let bin_raw = binary_fd.as_raw_fd();

        // SAFETY: `cw-holder-init` is single-threaded; between `fork()` and
        // `execveat()`/`_exit()` the child executes only async-signal-safe
        // syscalls (`sigprocmask`, `fcntl`, `syscall(SYS_execveat)`, `_exit`)
        // using pre-allocated CString buffers.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(HolderError::Spawn(format!(
                "fork failed: {}",
                io::Error::last_os_error()
            )));
        }
        if pid == 0 {
            // Unblock signals in the child (PID 1 blocks SIGCHLD/SIGTERM for signalfd).
            // SAFETY: stack-allocated `sigset_t` initialized by `sigemptyset`.
            unsafe {
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            }
            // Clear FD_CLOEXEC ONLY on explicitly inherited FDSTORE descriptors.
            for &fd in inherit_fds {
                // SAFETY: `fd` is an open descriptor in the child inherited from PID 1.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
                    // SAFETY: immediate async-signal-safe termination on child setup failure.
                    unsafe { libc::_exit(126) };
                }
            }
            // SAFETY: `bin_raw` is an open sealed memfd; `argv_ptrs` and `env_ptrs`
            // are NUL-terminated arrays of valid NUL-terminated C strings.
            unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    bin_raw,
                    c"".as_ptr(),
                    argv_ptrs.as_ptr(),
                    env_ptrs.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
                libc::_exit(127);
            }
        }
        u32::try_from(pid).map_err(|_| HolderError::Spawn(format!("invalid child pid {pid}")))
    }

    /// Duplicate a descriptor with `O_CLOEXEC` starting at fd >= 3.
    pub fn dup_fd_cloexec(fd: BorrowedFd<'_>) -> Result<OwnedFd, HolderError> {
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC, 3)` duplicates a valid borrowed fd.
        let new_fd = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if new_fd < 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `fcntl` returned a valid newly owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
    }

    /// Helper to send a frame using `OwnedFd` slices.
    pub fn borrow_fds(fds: &[OwnedFd]) -> Vec<BorrowedFd<'_>> {
        fds.iter().map(|fd| fd.as_fd()).collect()
    }

    /// Ensures `<holder_socket_dir>/s` exists as a non-symlink directory that
    /// satisfies `codewire_local_vmm::socket_dir`'s temporary-directory check:
    /// root-owned sticky (`0o1777`) when running as root (with parent traversal
    /// `o+x` so unprivileged per-VM UIDs can reach their `cw-<uid>` root while
    /// `holder.sock` remains `0600`), or `0o700` in non-root test environments.
    pub fn ensure_shared_socket_base_dir(holder_dir: &std::path::Path) -> Result<(), HolderError> {
        use rustix::fs::{Mode, OFlags, fchmod, fstat, open};
        use std::fs;

        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root {
            let parent_fd = open(
                holder_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
            let parent_stat =
                fstat(&parent_fd).map_err(|err| HolderError::Io(io::Error::from(err)))?;
            let current_mode = parent_stat.st_mode & 0o7777;
            if current_mode & 0o001 == 0 {
                fchmod(&parent_fd, Mode::from_raw_mode(current_mode | 0o011))
                    .map_err(|err| HolderError::Io(io::Error::from(err)))?;
            }
        }

        let base_dir = holder_dir.join("s");
        match fs::create_dir(&base_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(HolderError::Io(err)),
        }
        let base_fd = open(
            &base_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        let target_mode = if is_root { 0o1777 } else { 0o700 };
        fchmod(&base_fd, Mode::from_raw_mode(target_mode))
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        Ok(())
    }

    /// Bind `holder.sock` with mode `0600` and non-blocking accept mode,
    /// preparing `<holder_dir>/s` without following symlinks.
    pub fn bind_holder_listener(
        socket_path: &std::path::Path,
    ) -> Result<std::os::unix::net::UnixListener, HolderError> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
            ensure_shared_socket_base_dir(parent)?;
        }
        if socket_path.exists() {
            fs::remove_file(socket_path)?;
        }
        let listener = UnixListener::bind(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// Block `SIGCHLD`, `SIGTERM`, and `SIGINT` and return a non-blocking
    /// `O_CLOEXEC` `signalfd` for single-threaded PID 1 supervision.
    pub fn create_supervisor_signalfd() -> Result<OwnedFd, HolderError> {
        // SAFETY: initialize `sigset_t`, block `SIGCHLD`/`SIGTERM`/`SIGINT`,
        // and open a non-blocking `O_CLOEXEC` `signalfd`.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut mask);
            libc::sigaddset(&raw mut mask, libc::SIGCHLD);
            libc::sigaddset(&raw mut mask, libc::SIGTERM);
            libc::sigaddset(&raw mut mask, libc::SIGINT);
            if libc::sigprocmask(libc::SIG_BLOCK, &raw const mask, std::ptr::null_mut()) != 0 {
                return Err(HolderError::Io(io::Error::last_os_error()));
            }
            let fd = libc::signalfd(-1, &raw const mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(HolderError::Io(io::Error::last_os_error()));
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    /// Drain all pending records from `signal_fd`, returning `true` if
    /// `SIGTERM` or `SIGINT` was received.
    pub fn drain_signalfd_shutdown(signal_fd: BorrowedFd<'_>) -> Result<bool, HolderError> {
        let mut shutdown = false;
        let sz = std::mem::size_of::<libc::signalfd_siginfo>();
        // SAFETY: `signalfd_siginfo` is a plain C struct safe to zero-init.
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: `info` is valid writable memory of size `sz`.
            let n = unsafe {
                libc::read(
                    signal_fd.as_raw_fd(),
                    (&raw mut info).cast::<libc::c_void>(),
                    sz,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    break;
                }
                return Err(HolderError::Io(err));
            }
            if usize::try_from(n).unwrap_or(0) != sz {
                break;
            }
            let signo = libc::c_int::try_from(info.ssi_signo).unwrap_or(0);
            if signo == libc::SIGTERM || signo == libc::SIGINT {
                shutdown = true;
            }
        }
        Ok(shutdown)
    }

    /// Configure send and receive timeouts on an `AF_UNIX` control socket.
    pub fn set_socket_timeouts(fd: BorrowedFd<'_>, timeout: std::time::Duration) {
        let tv = libc::timeval {
            tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(5),
            tv_usec: libc::suseconds_t::from(timeout.subsec_micros()),
        };
        let sz = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16);
        // SAFETY: `tv` is a valid `timeval` of size `sz` on an open socket fd.
        unsafe {
            // Best-effort socket timeouts on internal control socketpair.
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                sz,
            );
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                sz,
            );
        }
    }

    /// Reap all exited direct or reparented children non-blockingly and return
    /// every `(pid, raw_wait_status)` pair so callers never lose a tracked
    /// child's exit status (such as `active_holder` exiting while awaiting a
    /// hot-swap candidate).
    pub fn reap_all_nonblocking() -> Vec<(u32, libc::c_int)> {
        let mut reaped_list = Vec::new();
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: non-blocking `waitpid(-1, &status, WNOHANG)` reaps exited children.
            let reaped = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
            if reaped <= 0 {
                break;
            }
            if let Ok(pid) = u32::try_from(reaped) {
                reaped_list.push((pid, status));
            }
        }
        reaped_list
    }

    /// Reap direct child `pid` if already exited; otherwise send `SIGKILL` and
    /// synchronously reap `pid`. Targets only `pid` so unrelated children (such
    /// as `active_holder`) are never reaped and discarded.
    pub fn reap_or_kill_pid(pid: u32) -> libc::c_int {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return -1;
        };
        let mut status: libc::c_int = 0;
        // SAFETY: non-blocking `waitpid` scoped exclusively to direct child `raw_pid`.
        let reaped = unsafe { libc::waitpid(raw_pid, &raw mut status, libc::WNOHANG) };
        if reaped == raw_pid {
            return status;
        }
        kill_and_reap_pid(pid)
    }

    /// Send `SIGKILL` to direct child `pid` and synchronously reap it.
    pub fn kill_and_reap_pid(pid: u32) -> libc::c_int {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return -1;
        };
        // SAFETY: sending `SIGKILL` and reaping our direct child PID `raw_pid`.
        unsafe {
            // Best-effort SIGKILL; child may already have exited before kill.
            let _ = libc::kill(raw_pid, libc::SIGKILL);
            let mut status: libc::c_int = 0;
            loop {
                let rc = libc::waitpid(raw_pid, &raw mut status, 0);
                if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            status
        }
    }
}

#[cfg(test)]
mod tests;
