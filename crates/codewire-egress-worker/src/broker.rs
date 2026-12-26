//! Confined host process for one local environment's general egress policy.
//!
//! The runner supplies one already-connected AF_UNIX stream containing a
//! generation-bound bootstrap record, an exact confinement admission after
//! process capture, and then the authenticated admission session of the broker
//! IPC. The other IPC sessions (#2638) are inherited at fixed descriptors. The
//! process accepts no configuration from files or environment variables.
//!
//! Started with `--intercept-handoff`, it also inherits a
//! `SOCK_STREAM` Unix socket to the environment's front door at
//! [`EGRESS_BROKER_HANDOFF_FD`], reads its interception bindings from the
//! control channel before it is ready, and hands every intercepted dial over
//! instead of refusing it (#3999). Started to refuse them
//! ([`BrokerIntercepts::Refuse`]), it reads its bindings the same way but has
//! no front door, so every dial they intercept is refused (#4001).

use std::io::{self, Read as _, Write as _};
use std::os::fd::{FromRawFd as _, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::Duration;

use crate::broker_control::ControlFrame;
use codewire_egress_broker::adapters::{SystemDnsResolver, SystemTcpConnector, SystemUdpConnector};
use codewire_egress_broker::ipc::{
    BROKER_IPC_KEY_LEN, BROKER_IPC_SESSIONS, BrokerIpcBinding, BrokerIpcKey, serve_broker_ipc,
};
use codewire_egress_broker::refusals::RefusalFold;
use codewire_egress_broker::{PolicyEgressBroker, SystemBrokerClock};
use codewire_egress_policy::{CompiledPolicy, PolicyDocument, RouteClass};
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use codewire_confinement::linux::{
    install_deny_all_filesystem_domain, lock_process_privileges, require_single_threaded_process,
};

pub const EGRESS_BROKER_BOOTSTRAP_FD: RawFd = 4;
/// The runner's one-way host-address control socket (#2614).
pub const EGRESS_BROKER_HOST_ADDRESSES_FD: RawFd = 5;
/// IPC sessions after the admission session (#2638) are inherited at this
/// descriptor and the ones after it, in session order.
pub const EGRESS_BROKER_FIRST_SESSION_FD: RawFd = 6;
/// Inherited IPC sessions: every session but the bootstrap stream's.
pub const EGRESS_BROKER_INHERITED_SESSIONS: usize = BROKER_IPC_SESSIONS - 1;
/// The front-door hand-off socket, after the sessions (#3999).
pub const EGRESS_BROKER_HANDOFF_FD: RawFd =
    EGRESS_BROKER_FIRST_SESSION_FD + EGRESS_BROKER_INHERITED_SESSIONS as RawFd;
pub const EGRESS_BROKER_PREPARED_MESSAGE: &[u8] = b"CWEBB1 prepared\n";
pub const EGRESS_BROKER_CONFINE_MESSAGE: &[u8] = b"CWEBB1 confine\n";
mod handoff;

pub const EGRESS_BROKER_READY_MESSAGE: &[u8] = b"CWEBB1 ready\n";
pub const EGRESS_BROKER_STATUS_MAX_BYTES: usize = 64;
/// The fixed header: magic, identity, the policy's digest and the IPC key.
/// The canonical policy document follows it, length-prefixed (#2537).
pub const EGRESS_BROKER_BOOTSTRAP_LEN: usize = 96;
pub const EGRESS_BROKER_POLICY_DIGEST_OFFSET: usize = 32;
/// The most document bytes a bootstrap carries: the library's ceiling.
pub const EGRESS_BROKER_POLICY_DOCUMENT_MAX: usize =
    codewire_egress_policy::MAX_POLICY_DOCUMENT_BYTES;

const BOOTSTRAP_MAGIC: &[u8; 8] = b"CWEBB2\0\0";
const POLICY_DIGEST_LEN: usize = 32;
const POLICY_DIGEST_END: usize = EGRESS_BROKER_POLICY_DIGEST_OFFSET + POLICY_DIGEST_LEN;
const KEY_OFFSET: usize = POLICY_DIGEST_END;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
pub const EGRESS_BROKER_CONFINEMENT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(20);
/// Minimum soft `RLIMIT_NOFILE` required for the broker to comfortably hold
/// bounded outbound UDP sockets (up to 256) alongside TCP, DNS, and IPC FDs.
pub const MIN_BROKER_NOFILE_LIMIT: u64 = 1_024;
const TARGET_BROKER_NOFILE_LIMIT: u64 = 4_096;

/// Ensure the broker's soft `RLIMIT_NOFILE` covers at least
/// [`MIN_BROKER_NOFILE_LIMIT`] before confinement, raising soft toward
/// `min(hard, TARGET_BROKER_NOFILE_LIMIT)` when the process inherited a lower
/// soft limit (for example macOS's 256-FD default).
fn ensure_broker_nofile_limit() -> io::Result<u64> {
    let mut limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let current = limit.current.unwrap_or(u64::MAX);
    if current >= MIN_BROKER_NOFILE_LIMIT {
        return Ok(current);
    }
    let desired = match limit.maximum {
        Some(hard) => hard.min(TARGET_BROKER_NOFILE_LIMIT),
        None => TARGET_BROKER_NOFILE_LIMIT,
    };
    if desired > current {
        limit.current = Some(desired);
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .map_err(io::Error::from)?;
    }
    let updated = rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .unwrap_or(u64::MAX);
    if updated < MIN_BROKER_NOFILE_LIMIT {
        return Err(io::Error::other(format!(
            "broker RLIMIT_NOFILE {updated} is below minimum {MIN_BROKER_NOFILE_LIMIT}"
        )));
    }
    Ok(updated)
}

#[cfg(target_os = "linux")]
const BROKER_DENIED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_socketpair,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_getfd,
    libc::SYS_process_madvise,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_reboot,
    libc::SYS_capset,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_setgroups,
    libc::SYS_prctl,
];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const BROKER_ARCH_DENIED_SYSCALLS: &[libc::c_long] = &[libc::SYS_fork, libc::SYS_vfork];
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const BROKER_ARCH_DENIED_SYSCALLS: &[libc::c_long] = &[];

#[cfg(target_os = "macos")]
fn require_single_threaded_process() -> io::Result<()> {
    codewire_confinement::darwin::require_single_thread()
}

/// Darwin has no no-new-privileges or dumpability switch; the broker never
/// executes anything after the Seatbelt profile below refuses process
/// creation.
#[cfg(target_os = "macos")]
fn lock_process_privileges() -> io::Result<()> {
    Ok(())
}

/// Darwin replaces Landlock and the INET-only syscall filter with one Seatbelt
/// profile, installed at the same point: outbound TCP and the broker's own DNS
/// remain, and files, processes, signals, Mach services, Unix sockets and
/// listeners are refused.
#[cfg(target_os = "macos")]
fn install_deny_all_filesystem_domain() -> io::Result<()> {
    crate::darwin::confine_egress_broker()
}

/// The Seatbelt profile installed with the filesystem layer already covers
/// what the Linux syscall layer adds.
#[cfg(target_os = "macos")]
fn install_inet_socket_only_syscalls() -> io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressBrokerStartupFailure {
    InvalidIdentity,
    InheritedDescriptor,
    AmbientEnvironment,
    ThreadConfinement,
    BootstrapIo,
    InvalidBootstrap,
    PolicyMismatch,
    ResolverInitialization,
    PrivilegeConfinement,
    FilesystemConfinement,
    SyscallConfinement,
    StatusIo,
    Protocol,
    HostAddresses,
}

impl EgressBrokerStartupFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidIdentity => "invalid-identity",
            Self::InheritedDescriptor => "inherited-descriptor",
            Self::AmbientEnvironment => "ambient-environment",
            Self::ThreadConfinement => "thread-confinement",
            Self::BootstrapIo => "bootstrap-io",
            Self::InvalidBootstrap => "invalid-bootstrap",
            Self::PolicyMismatch => "policy-mismatch",
            Self::ResolverInitialization => "resolver-initialization",
            Self::PrivilegeConfinement => "privilege-confinement",
            Self::FilesystemConfinement => "filesystem-confinement",
            Self::SyscallConfinement => "syscall-confinement",
            Self::StatusIo => "status-io",
            Self::Protocol => "protocol",
            Self::HostAddresses => "host-addresses",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Self::InvalidIdentity => 60,
            Self::InheritedDescriptor => 61,
            Self::AmbientEnvironment => 62,
            Self::ThreadConfinement => 63,
            Self::BootstrapIo => 64,
            Self::InvalidBootstrap => 65,
            Self::PolicyMismatch => 66,
            Self::ResolverInitialization => 67,
            Self::PrivilegeConfinement => 68,
            Self::FilesystemConfinement => 69,
            Self::SyscallConfinement => 70,
            Self::StatusIo => 71,
            Self::Protocol => 72,
            Self::HostAddresses => 73,
        }
    }

    pub fn runner_error_code(self) -> &'static str {
        match self {
            Self::InvalidIdentity => "egress_broker_invalid_identity",
            Self::InheritedDescriptor => "egress_broker_inherited_descriptor",
            Self::AmbientEnvironment => "egress_broker_ambient_environment",
            Self::ThreadConfinement => "egress_broker_thread_confinement",
            Self::BootstrapIo => "egress_broker_bootstrap_io",
            Self::InvalidBootstrap => "egress_broker_invalid_bootstrap",
            Self::PolicyMismatch => "egress_broker_policy_mismatch",
            Self::ResolverInitialization => "egress_broker_resolver_initialization",
            Self::PrivilegeConfinement => "egress_broker_privilege_confinement",
            Self::FilesystemConfinement => "egress_broker_filesystem_confinement",
            Self::SyscallConfinement => "egress_broker_syscall_confinement",
            Self::StatusIo => "egress_broker_status_io",
            Self::Protocol => "egress_broker_protocol",
            Self::HostAddresses => "egress_broker_host_addresses",
        }
    }

    pub fn from_exit_code(code: i32) -> Option<Self> {
        ALL_FAILURES
            .into_iter()
            .find(|failure| failure.exit_code() == code)
    }

    fn message(self) -> &'static [u8] {
        match self {
            Self::InvalidIdentity => b"CWEBB1 failed-invalid-identity\n",
            Self::InheritedDescriptor => b"CWEBB1 failed-inherited-descriptor\n",
            Self::AmbientEnvironment => b"CWEBB1 failed-ambient-environment\n",
            Self::ThreadConfinement => b"CWEBB1 failed-thread-confinement\n",
            Self::BootstrapIo => b"CWEBB1 failed-bootstrap-io\n",
            Self::InvalidBootstrap => b"CWEBB1 failed-invalid-bootstrap\n",
            Self::PolicyMismatch => b"CWEBB1 failed-policy-mismatch\n",
            Self::ResolverInitialization => b"CWEBB1 failed-resolver-initialization\n",
            Self::PrivilegeConfinement => b"CWEBB1 failed-privilege-confinement\n",
            Self::FilesystemConfinement => b"CWEBB1 failed-filesystem-confinement\n",
            Self::SyscallConfinement => b"CWEBB1 failed-syscall-confinement\n",
            Self::StatusIo => b"CWEBB1 failed-status-io\n",
            Self::Protocol => b"CWEBB1 failed-protocol\n",
            Self::HostAddresses => b"CWEBB1 failed-host-addresses\n",
        }
    }
}

const ALL_FAILURES: [EgressBrokerStartupFailure; 14] = [
    EgressBrokerStartupFailure::InvalidIdentity,
    EgressBrokerStartupFailure::InheritedDescriptor,
    EgressBrokerStartupFailure::AmbientEnvironment,
    EgressBrokerStartupFailure::ThreadConfinement,
    EgressBrokerStartupFailure::BootstrapIo,
    EgressBrokerStartupFailure::InvalidBootstrap,
    EgressBrokerStartupFailure::PolicyMismatch,
    EgressBrokerStartupFailure::ResolverInitialization,
    EgressBrokerStartupFailure::PrivilegeConfinement,
    EgressBrokerStartupFailure::FilesystemConfinement,
    EgressBrokerStartupFailure::SyscallConfinement,
    EgressBrokerStartupFailure::StatusIo,
    EgressBrokerStartupFailure::Protocol,
    EgressBrokerStartupFailure::HostAddresses,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressBrokerStartupStatus {
    Ready,
    Failed(EgressBrokerStartupFailure),
}

pub fn decode_egress_broker_startup_status(bytes: &[u8]) -> Option<EgressBrokerStartupStatus> {
    if bytes == EGRESS_BROKER_READY_MESSAGE {
        return Some(EgressBrokerStartupStatus::Ready);
    }
    ALL_FAILURES
        .into_iter()
        .find(|failure| bytes == failure.message())
        .map(EgressBrokerStartupStatus::Failed)
}

#[derive(Debug, thiserror::Error)]
pub enum EgressBrokerProcessError {
    #[error("egress broker identity is invalid")]
    InvalidIdentity,
    #[error("egress broker inherited descriptor is invalid")]
    InheritedDescriptor,
    #[error("egress broker refuses an ambient environment")]
    AmbientEnvironment,
    #[error("egress broker requires an exact single-threaded runtime")]
    ThreadConfinement,
    #[error("egress broker bootstrap I/O failed")]
    BootstrapIo,
    #[error("egress broker bootstrap is invalid")]
    InvalidBootstrap,
    #[error("egress broker bootstrap policy does not match the compiled policy")]
    PolicyMismatch,
    #[error("egress broker system resolver initialization failed")]
    ResolverInitialization,
    #[error("egress broker privilege confinement failed")]
    PrivilegeConfinement,
    #[error("egress broker filesystem confinement failed")]
    FilesystemConfinement,
    #[error("egress broker syscall confinement failed")]
    SyscallConfinement,
    #[error("egress broker startup-status I/O failed")]
    StatusIo,
    #[error("egress broker authenticated protocol failed")]
    Protocol,
    /// The runner's control channel failed: its host addresses could not be
    /// read (the broker never runs without them, #2614), or a frame on it
    /// was malformed.
    #[error("egress broker control channel failed")]
    HostAddresses,
}

impl EgressBrokerProcessError {
    pub fn exit_code(&self) -> i32 {
        self.startup_failure().exit_code()
    }

    fn startup_failure(&self) -> EgressBrokerStartupFailure {
        match self {
            Self::InvalidIdentity => EgressBrokerStartupFailure::InvalidIdentity,
            Self::InheritedDescriptor => EgressBrokerStartupFailure::InheritedDescriptor,
            Self::AmbientEnvironment => EgressBrokerStartupFailure::AmbientEnvironment,
            Self::ThreadConfinement => EgressBrokerStartupFailure::ThreadConfinement,
            Self::BootstrapIo => EgressBrokerStartupFailure::BootstrapIo,
            Self::InvalidBootstrap => EgressBrokerStartupFailure::InvalidBootstrap,
            Self::PolicyMismatch => EgressBrokerStartupFailure::PolicyMismatch,
            Self::ResolverInitialization => EgressBrokerStartupFailure::ResolverInitialization,
            Self::PrivilegeConfinement => EgressBrokerStartupFailure::PrivilegeConfinement,
            Self::FilesystemConfinement => EgressBrokerStartupFailure::FilesystemConfinement,
            Self::SyscallConfinement => EgressBrokerStartupFailure::SyscallConfinement,
            Self::StatusIo => EgressBrokerStartupFailure::StatusIo,
            Self::Protocol => EgressBrokerStartupFailure::Protocol,
            Self::HostAddresses => EgressBrokerStartupFailure::HostAddresses,
        }
    }
}

struct Bootstrap {
    binding: BrokerIpcBinding,
    key: BrokerIpcKey,
}

struct PreparedBroker {
    bootstrap: Bootstrap,
    policy: CompiledPolicy,
}

/// Encode the private bootstrap record written by the environment runner:
/// the fixed header, then the selected policy's canonical document, which the
/// broker compiles and checks against the header's digest. The HMAC key is
/// never accepted through argv, environment, or disk.
pub fn encode_egress_broker_bootstrap(
    environment_id: Uuid,
    generation: u64,
    key: &[u8; BROKER_IPC_KEY_LEN],
    policy: &CompiledPolicy,
) -> Result<Zeroizing<Vec<u8>>, EgressBrokerProcessError> {
    validate_identity(environment_id, generation)?;
    if key.iter().all(|byte| *byte == 0) {
        return Err(EgressBrokerProcessError::InvalidBootstrap);
    }
    let document = policy
        .canonical_json()
        .map_err(|_| EgressBrokerProcessError::InvalidBootstrap)?;
    if document.len() > EGRESS_BROKER_POLICY_DOCUMENT_MAX {
        return Err(EgressBrokerProcessError::InvalidBootstrap);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        EGRESS_BROKER_BOOTSTRAP_LEN + 4 + document.len(),
    ));
    bytes.extend_from_slice(BOOTSTRAP_MAGIC);
    bytes.extend_from_slice(environment_id.as_bytes());
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(policy.digest().as_bytes());
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(
        &u32::try_from(document.len())
            .expect("bounded policy document")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&document);
    Ok(bytes)
}

/// What a broker does with the dials its interception bindings name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokerIntercepts {
    /// No bindings at startup; any that arrive later are refused.
    Off,
    /// Bindings before it is ready, each dial they name handed to the front
    /// door at [`EGRESS_BROKER_HANDOFF_FD`].
    HandOff,
    /// Bindings before it is ready, and no front door: each dial they name
    /// is refused as `intercept_unavailable`, never dialled.
    Refuse,
}

/// Entrypoint used only by the hidden `cw` broker command.
pub async fn run_inherited_egress_broker(
    environment_id: Uuid,
    generation: u64,
    intercept_handoff: bool,
) -> Result<(), EgressBrokerProcessError> {
    let intercepts = if intercept_handoff {
        BrokerIntercepts::HandOff
    } else {
        BrokerIntercepts::Off
    };
    run_broker(environment_id, generation, intercepts, true).await
}

/// [`run_inherited_egress_broker`], with what it does with intercepted dials.
/// It reports its refusals only with `report_refusals`, which its runner
/// asks for only when it reads every broker frame: a runner that reads
/// acknowledgements alone ends the channel at the first report.
pub async fn run_inherited_egress_broker_intercepting(
    environment_id: Uuid,
    generation: u64,
    intercepts: BrokerIntercepts,
    report_refusals: bool,
) -> Result<(), EgressBrokerProcessError> {
    run_broker(environment_id, generation, intercepts, report_refusals).await
}

/// The broker process. With `report_refusals`, it folds its refusals and
/// reports them to its runner on the control channel (#5058).
async fn run_broker(
    environment_id: Uuid,
    generation: u64,
    intercepts: BrokerIntercepts,
    report_refusals: bool,
) -> Result<(), EgressBrokerProcessError> {
    let mut bootstrap = inherited_std_unix_stream(EGRESS_BROKER_BOOTSTRAP_FD)?;
    let handoff = (intercepts == BrokerIntercepts::HandOff)
        .then(|| handoff::inherited_handoff(EGRESS_BROKER_HANDOFF_FD, environment_id))
        .transpose()?;
    let control = inherited_std_unix_stream(EGRESS_BROKER_HOST_ADDRESSES_FD)?;
    let sessions = (0..EGRESS_BROKER_INHERITED_SESSIONS)
        .map(|index| {
            let session =
                inherited_std_unix_stream(EGRESS_BROKER_FIRST_SESSION_FD + index as RawFd)?;
            session
                .set_nonblocking(true)
                .map_err(|_| EgressBrokerProcessError::InheritedDescriptor)?;
            Ok(session)
        })
        .collect::<Result<Vec<_>, EgressBrokerProcessError>>()?;
    bootstrap
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    bootstrap
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;

    let (prepared, resolver) = match prepare_broker(&mut bootstrap, environment_id, generation) {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = write_status(&bootstrap, error.startup_failure().message());
            return Err(error);
        }
    };
    let PreparedBroker {
        bootstrap: decoded,
        policy,
    } = prepared;
    let refusals = report_refusals.then(|| Arc::new(RefusalFold::new()));
    let mut broker = PolicyEgressBroker::new(
        policy,
        RouteClass::General,
        Arc::new(resolver),
        Arc::new(SystemTcpConnector::new()),
        Arc::new(SystemBrokerClock::new()),
    )
    .with_udp_connector(Arc::new(SystemUdpConnector::new()));
    if let Some(fold) = &refusals {
        broker = broker.with_refusal_fold(Arc::clone(fold));
    }
    let broker = Arc::new(handoff::with_handoff(broker, handoff));

    // The host's own addresses, and the interception bindings when handing
    // off, arrive before the broker can admit anything; every later update
    // replaces them (#2614, #3999).
    let control = match receive_startup_control(control, &broker, intercepts).await {
        Ok(control) => control,
        Err(error) => {
            let _ = write_status(&bootstrap, error.startup_failure().message());
            return Err(error);
        }
    };

    if let Err(error) = await_confinement_admission(&mut bootstrap) {
        let _ = write_status(&bootstrap, error.startup_failure().message());
        return Err(error);
    }

    bootstrap
        .set_read_timeout(None)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    bootstrap
        .set_write_timeout(None)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    bootstrap
        .set_nonblocking(true)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;

    let _ = ensure_broker_nofile_limit();

    let confinement = lock_process_privileges()
        .map_err(|_| EgressBrokerProcessError::PrivilegeConfinement)
        .and_then(|()| {
            install_deny_all_filesystem_domain()
                .map_err(|_| EgressBrokerProcessError::FilesystemConfinement)
        })
        .and_then(|()| {
            #[cfg(target_os = "linux")]
            let installed =
                handoff::install_broker_syscalls(intercepts == BrokerIntercepts::HandOff);
            #[cfg(target_os = "macos")]
            let installed = install_inet_socket_only_syscalls();
            installed.map_err(|_| EgressBrokerProcessError::SyscallConfinement)
        });
    if let Err(error) = confinement {
        let _ = write_status(&bootstrap, error.startup_failure().message());
        return Err(error);
    }

    let mut stream = tokio::net::UnixStream::from_std(bootstrap)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    // The bootstrap stream becomes the admission session, then the rest.
    let mut streams = Vec::with_capacity(BROKER_IPC_SESSIONS);
    for session in sessions {
        streams.push(
            tokio::net::UnixStream::from_std(session)
                .map_err(|_| EgressBrokerProcessError::InheritedDescriptor)?,
        );
    }
    stream
        .write_all(EGRESS_BROKER_READY_MESSAGE)
        .await
        .map_err(|_| EgressBrokerProcessError::StatusIo)?;
    stream
        .flush()
        .await
        .map_err(|_| EgressBrokerProcessError::StatusIo)?;
    streams.insert(0, stream);
    // A malformed frame or a closed control socket fails the broker closed.
    tokio::select! {
        served = serve_broker_ipc(streams, decoded.binding, decoded.key, Arc::clone(&broker)) => {
            served.map_err(|_| EgressBrokerProcessError::Protocol)
        }
        () = serve_control(control, &*broker, refusals) => Err(EgressBrokerProcessError::HostAddresses),
    }
}

/// The control channel once the broker is ready: every update the runner
/// sends, and the refusal reports when the broker makes them. It returns
/// when the channel fails.
async fn serve_control<R, C, K>(
    control: tokio::net::UnixStream,
    broker: &PolicyEgressBroker<R, C, K>,
    refusals: Option<Arc<RefusalFold>>,
) where
    R: codewire_egress_broker::DnsResolver,
    C: codewire_egress_broker::TcpConnector,
    K: codewire_egress_broker::BrokerClock,
{
    let (reader, writer) = control.into_split();
    serve_control_io(reader, writer, broker, refusals).await;
}

/// [`serve_control`] over split halves, testable with any stream pair.
pub(crate) async fn serve_control_io<Rd, Wr, R, C, K>(
    mut reader: Rd,
    writer: Wr,
    broker: &PolicyEgressBroker<R, C, K>,
    refusals: Option<Arc<RefusalFold>>,
) where
    Rd: tokio::io::AsyncRead + Unpin,
    Wr: tokio::io::AsyncWrite + Unpin,
    R: codewire_egress_broker::DnsResolver,
    C: codewire_egress_broker::TcpConnector,
    K: codewire_egress_broker::BrokerClock,
{
    let writer = tokio::sync::Mutex::new(writer);
    let updates = async {
        loop {
            match crate::broker_control::read_control_frame(&mut reader).await {
                Ok(ControlFrame::HostAddresses(addresses)) => {
                    broker.set_host_addresses(addresses).await;
                }
                // Every flow whose outcome the new bindings change ends.
                Ok(ControlFrame::ReplaceIntercepts(intercepts)) => {
                    broker.replace_intercepts(intercepts).await;
                    let ack = crate::broker_control::encode_intercepts_ack();
                    let mut writer = writer.lock().await;
                    if writer.write_all(&ack).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                // A new revision applies at once, and every flow it refuses
                // ends before the runner hears it is enforced (#2537). Any
                // refusal folded before the swap is flushed ahead of the ack.
                Ok(ControlFrame::ReplacePolicy(policy)) => {
                    let enforced = broker.replace_policy(policy).await.current_digest();
                    let ack = crate::broker_control::encode_policy_ack(enforced);
                    let mut writer = writer.lock().await;
                    if let Some(fold) = refusals.as_deref()
                        && crate::broker_control::flush_refusals_locked(fold, &mut *writer)
                            .await
                            .is_err()
                    {
                        break;
                    }
                    if writer.write_all(&ack).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                // Runner-initiated flush: drain every refusal folded so far
                // ahead of the flush ack so reads never wait on the 1 s pace.
                Ok(ControlFrame::FlushRefusals) => {
                    let ack = crate::broker_control::encode_refusal_flush_ack();
                    let mut writer = writer.lock().await;
                    if let Some(fold) = refusals.as_deref()
                        && crate::broker_control::flush_refusals_locked(fold, &mut *writer)
                            .await
                            .is_err()
                    {
                        break;
                    }
                    if writer.write_all(&ack).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };
    let reports = async {
        match &refusals {
            Some(fold) => {
                // It returns only when the channel failed, which ends the
                // broker either way.
                let _ = crate::broker_control::report_refusals(fold, &writer).await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = updates => {}
        () = reports => {}
    }
}

/// The runner's control channel at startup: the host addresses, then the
/// interception bindings unless interception is off.
async fn receive_startup_control<R, C, K>(
    control: StdUnixStream,
    broker: &PolicyEgressBroker<R, C, K>,
    intercepts: BrokerIntercepts,
) -> Result<tokio::net::UnixStream, EgressBrokerProcessError>
where
    R: codewire_egress_broker::DnsResolver,
    C: codewire_egress_broker::TcpConnector,
    K: codewire_egress_broker::BrokerClock,
{
    let mut control = receive_host_addresses(control, broker).await?;
    if intercepts != BrokerIntercepts::Off {
        handoff::receive_intercepts(&mut control, broker).await?;
    }
    Ok(control)
}

async fn receive_host_addresses<R, C, K>(
    control: StdUnixStream,
    broker: &PolicyEgressBroker<R, C, K>,
) -> Result<tokio::net::UnixStream, EgressBrokerProcessError>
where
    R: codewire_egress_broker::DnsResolver,
    C: codewire_egress_broker::TcpConnector,
    K: codewire_egress_broker::BrokerClock,
{
    control
        .set_nonblocking(true)
        .map_err(|_| EgressBrokerProcessError::HostAddresses)?;
    let mut control = tokio::net::UnixStream::from_std(control)
        .map_err(|_| EgressBrokerProcessError::HostAddresses)?;
    let addresses = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        crate::host_addresses::read_frame(&mut control),
    )
    .await
    .map_err(|_| EgressBrokerProcessError::HostAddresses)?
    .map_err(|_| EgressBrokerProcessError::HostAddresses)?;
    broker.set_host_addresses(addresses).await;
    Ok(control)
}

fn await_confinement_admission(
    bootstrap: &mut StdUnixStream,
) -> Result<(), EgressBrokerProcessError> {
    write_status(bootstrap, EGRESS_BROKER_PREPARED_MESSAGE)
        .map_err(|_| EgressBrokerProcessError::StatusIo)?;
    bootstrap
        .set_read_timeout(Some(EGRESS_BROKER_CONFINEMENT_ADMISSION_TIMEOUT))
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    let mut admission = [0_u8; EGRESS_BROKER_CONFINE_MESSAGE.len()];
    bootstrap
        .read_exact(&mut admission)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    if admission != EGRESS_BROKER_CONFINE_MESSAGE {
        return Err(EgressBrokerProcessError::Protocol);
    }
    Ok(())
}

fn prepare_broker(
    bootstrap: &mut StdUnixStream,
    environment_id: Uuid,
    generation: u64,
) -> Result<(PreparedBroker, SystemDnsResolver), EgressBrokerProcessError> {
    validate_identity(environment_id, generation)?;
    if crate::worker::ambient_environment_present() {
        return Err(EgressBrokerProcessError::AmbientEnvironment);
    }
    require_single_threaded_process().map_err(|_| EgressBrokerProcessError::ThreadConfinement)?;
    let mut bytes = Zeroizing::new([0_u8; EGRESS_BROKER_BOOTSTRAP_LEN]);
    bootstrap
        .read_exact(bytes.as_mut())
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    let policy = read_bootstrap_policy(bootstrap)?;
    let decoded = decode_bootstrap(bytes.as_ref(), environment_id, generation, &policy)?;
    let resolver = SystemDnsResolver::from_system_config()
        .map_err(|_| EgressBrokerProcessError::ResolverInitialization)?;
    Ok((
        PreparedBroker {
            bootstrap: decoded,
            policy,
        },
        resolver,
    ))
}

/// The length-prefixed canonical document after the header, compiled. Its
/// digest is checked against the header by [`decode_bootstrap`].
fn read_bootstrap_policy(
    bootstrap: &mut StdUnixStream,
) -> Result<CompiledPolicy, EgressBrokerProcessError> {
    let mut length = [0_u8; 4];
    bootstrap
        .read_exact(&mut length)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| EgressBrokerProcessError::InvalidBootstrap)?;
    if length == 0 || length > EGRESS_BROKER_POLICY_DOCUMENT_MAX {
        return Err(EgressBrokerProcessError::InvalidBootstrap);
    }
    let mut document = vec![0_u8; length];
    bootstrap
        .read_exact(&mut document)
        .map_err(|_| EgressBrokerProcessError::BootstrapIo)?;
    compile_bootstrap_policy(&document)
}

fn compile_bootstrap_policy(document: &[u8]) -> Result<CompiledPolicy, EgressBrokerProcessError> {
    let document: PolicyDocument =
        serde_json::from_slice(document).map_err(|_| EgressBrokerProcessError::PolicyMismatch)?;
    // The runner's own document: a standard Pod's may name its platform
    // peers (#5602), which no workload's policy can.
    CompiledPolicy::compile_bootstrap(document)
        .map_err(|_| EgressBrokerProcessError::PolicyMismatch)
}

fn decode_bootstrap(
    bytes: &[u8],
    expected_environment_id: Uuid,
    expected_generation: u64,
    policy: &CompiledPolicy,
) -> Result<Bootstrap, EgressBrokerProcessError> {
    validate_identity(expected_environment_id, expected_generation)?;
    if bytes.len() != EGRESS_BROKER_BOOTSTRAP_LEN || &bytes[..8] != BOOTSTRAP_MAGIC {
        return Err(EgressBrokerProcessError::InvalidBootstrap);
    }
    let environment_id =
        Uuid::from_slice(&bytes[8..24]).map_err(|_| EgressBrokerProcessError::InvalidBootstrap)?;
    let generation = u64::from_be_bytes(
        bytes[24..32]
            .try_into()
            .expect("fixed egress broker bootstrap generation"),
    );
    if environment_id != expected_environment_id || generation != expected_generation {
        return Err(EgressBrokerProcessError::InvalidBootstrap);
    }
    if bytes[EGRESS_BROKER_POLICY_DIGEST_OFFSET..POLICY_DIGEST_END] != *policy.digest().as_bytes() {
        return Err(EgressBrokerProcessError::PolicyMismatch);
    }
    let mut key = Zeroizing::new([0_u8; BROKER_IPC_KEY_LEN]);
    key.copy_from_slice(&bytes[KEY_OFFSET..]);
    let key =
        BrokerIpcKey::from_bytes(*key).map_err(|_| EgressBrokerProcessError::InvalidBootstrap)?;
    let binding = BrokerIpcBinding::new(environment_id, generation, policy.digest())
        .map_err(|_| EgressBrokerProcessError::InvalidBootstrap)?;
    Ok(Bootstrap { binding, key })
}

fn validate_identity(
    environment_id: Uuid,
    generation: u64,
) -> Result<(), EgressBrokerProcessError> {
    if environment_id.is_nil() || generation == 0 {
        Err(EgressBrokerProcessError::InvalidIdentity)
    } else {
        Ok(())
    }
}

fn inherited_std_unix_stream(descriptor: RawFd) -> Result<StdUnixStream, EgressBrokerProcessError> {
    // Darwin has no SO_DOMAIN and cannot read SO_ACCEPTCONN; the connected
    // AF_UNIX peer address below proves the domain and that it is no listener.
    #[cfg(target_os = "linux")]
    if socket_option(descriptor, libc::SO_DOMAIN)? != libc::AF_UNIX
        || socket_option(descriptor, libc::SO_ACCEPTCONN)? != 0
    {
        return Err(EgressBrokerProcessError::InheritedDescriptor);
    }
    if socket_option(descriptor, libc::SO_TYPE)? != libc::SOCK_STREAM {
        return Err(EgressBrokerProcessError::InheritedDescriptor);
    }
    // SAFETY: the struct is plain C data (integers, and pointers that may be null), for
    // which all-zero bytes are a valid value.
    let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut peer_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `peer` is a live `sockaddr_un` and `peer_len` holds its exact size, so the
    // kernel writes at most that many bytes into it and updates the length.
    if unsafe {
        libc::getpeername(
            descriptor,
            (&raw mut peer).cast::<libc::sockaddr>(),
            &mut peer_len,
        )
    } == -1
        || peer_len < std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t
        || peer_len as usize > std::mem::size_of::<libc::sockaddr_un>()
        || peer.sun_family as i32 != libc::AF_UNIX
    {
        return Err(EgressBrokerProcessError::InheritedDescriptor);
    }
    // SAFETY: the hidden process owns the fixed descriptor exactly once after
    // exec, and this is its only conversion into an owned stream.
    Ok(unsafe { StdUnixStream::from_raw_fd(descriptor) })
}

fn socket_option(descriptor: RawFd, option: i32) -> Result<i32, EgressBrokerProcessError> {
    let mut value = 0_i32;
    let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
    // SAFETY: `value` is a live `i32` and `length` holds its size, so the kernel writes
    // at most that many bytes into it.
    if unsafe {
        libc::getsockopt(
            descriptor,
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &mut length,
        )
    } == -1
        || length as usize != std::mem::size_of::<i32>()
    {
        return Err(EgressBrokerProcessError::InheritedDescriptor);
    }
    Ok(value)
}

fn write_status(stream: &StdUnixStream, message: &[u8]) -> io::Result<()> {
    if message.is_empty()
        || message.len() > EGRESS_BROKER_STATUS_MAX_BYTES
        || !message.ends_with(b"\n")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid egress broker status message",
        ));
    }
    let mut stream = stream;
    stream.write_all(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::net::Ipv4Addr;
    #[cfg(target_os = "linux")]
    use std::sync::mpsc;

    fn identity() -> (Uuid, u64) {
        (
            Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            9,
        )
    }

    #[test]
    fn bootstrap_is_exact_and_generation_policy_bound() {
        let (environment_id, generation) = identity();
        let key = [0x5a; BROKER_IPC_KEY_LEN];
        let policy = CompiledPolicy::open();
        let bytes =
            encode_egress_broker_bootstrap(environment_id, generation, &key, &policy).unwrap();
        let bytes = bytes[..EGRESS_BROKER_BOOTSTRAP_LEN].to_vec();
        let decoded =
            decode_bootstrap(bytes.as_ref(), environment_id, generation, &policy).unwrap();
        assert_eq!(decoded.binding.environment_id(), environment_id);
        assert_eq!(decoded.binding.generation(), generation);
        assert_eq!(decoded.binding.policy_digest(), policy.digest());

        let mut wrong_generation = bytes.clone();
        wrong_generation[31] ^= 1;
        assert!(matches!(
            decode_bootstrap(
                wrong_generation.as_ref(),
                environment_id,
                generation,
                &policy
            ),
            Err(EgressBrokerProcessError::InvalidBootstrap)
        ));

        let mut wrong_policy = bytes.clone();
        wrong_policy[EGRESS_BROKER_POLICY_DIGEST_OFFSET] ^= 1;
        assert!(matches!(
            decode_bootstrap(wrong_policy.as_ref(), environment_id, generation, &policy),
            Err(EgressBrokerProcessError::PolicyMismatch)
        ));
    }

    /// #2537: the bootstrap carries the selected policy itself. The broker
    /// enforces the document it compiles, and only if it is the one the
    /// header's digest names.
    #[test]
    fn bootstrap_carries_the_selected_policy_document() {
        let (environment_id, generation) = identity();
        let selected = codewire_egress_policy::typed::TypedPolicy::new([
            codewire_egress_policy::typed::AllowRule::new(
                codewire_egress_policy::typed::AllowTarget::parse("github.com").unwrap(),
                [443],
            )
            .unwrap(),
        ])
        .unwrap()
        .compile();
        let bytes = encode_egress_broker_bootstrap(environment_id, generation, &[7; 32], &selected)
            .unwrap();
        let (header, rest) = bytes.split_at(EGRESS_BROKER_BOOTSTRAP_LEN);
        let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        assert_eq!(rest.len(), 4 + length);
        let compiled = compile_bootstrap_policy(&rest[4..]).unwrap();
        assert_eq!(compiled.digest(), selected.digest());
        let decoded = decode_bootstrap(header, environment_id, generation, &compiled).unwrap();
        assert_eq!(decoded.binding.policy_digest(), selected.digest());

        // A different document than the header names is refused.
        let open = CompiledPolicy::open();
        assert!(matches!(
            decode_bootstrap(header, environment_id, generation, &open),
            Err(EgressBrokerProcessError::PolicyMismatch)
        ));
        assert!(matches!(
            compile_bootstrap_policy(b"{\"version\":1}"),
            Err(EgressBrokerProcessError::PolicyMismatch)
        ));
    }

    #[test]
    fn bootstrap_rejects_invalid_identity_magic_and_key() {
        let (environment_id, generation) = identity();
        assert!(matches!(
            encode_egress_broker_bootstrap(
                Uuid::nil(),
                generation,
                &[1; 32],
                &CompiledPolicy::open()
            ),
            Err(EgressBrokerProcessError::InvalidIdentity)
        ));
        assert!(matches!(
            encode_egress_broker_bootstrap(environment_id, 0, &[1; 32], &CompiledPolicy::open()),
            Err(EgressBrokerProcessError::InvalidIdentity)
        ));
        assert!(matches!(
            encode_egress_broker_bootstrap(
                environment_id,
                generation,
                &[0; 32],
                &CompiledPolicy::open()
            ),
            Err(EgressBrokerProcessError::InvalidBootstrap)
        ));
        let policy = CompiledPolicy::open();
        let mut bytes =
            encode_egress_broker_bootstrap(environment_id, generation, &[1; 32], &policy).unwrap();
        bytes[0] ^= 1;
        assert!(matches!(
            decode_bootstrap(bytes.as_ref(), environment_id, generation, &policy),
            Err(EgressBrokerProcessError::InvalidBootstrap)
        ));
    }

    #[test]
    fn startup_status_is_exact_bounded_and_typed() {
        assert_eq!(
            decode_egress_broker_startup_status(EGRESS_BROKER_READY_MESSAGE),
            Some(EgressBrokerStartupStatus::Ready)
        );
        assert_eq!(
            decode_egress_broker_startup_status(EGRESS_BROKER_PREPARED_MESSAGE),
            None
        );
        assert_eq!(
            decode_egress_broker_startup_status(EGRESS_BROKER_CONFINE_MESSAGE),
            None
        );
        for failure in ALL_FAILURES {
            assert!(failure.message().len() <= EGRESS_BROKER_STATUS_MAX_BYTES);
            assert_eq!(
                decode_egress_broker_startup_status(failure.message()),
                Some(EgressBrokerStartupStatus::Failed(failure))
            );
            assert_eq!(
                EgressBrokerStartupFailure::from_exit_code(failure.exit_code()),
                Some(failure)
            );
            assert!(failure.runner_error_code().len() <= 64);
            assert!(
                failure
                    .runner_error_code()
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
            let mut trailing = failure.message().to_vec();
            trailing.push(b'x');
            assert_eq!(decode_egress_broker_startup_status(&trailing), None);
        }
        assert_eq!(
            decode_egress_broker_startup_status(b"CWEBB1 failed-forged\n"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn single_thread_guard_rejects_an_extra_thread() {
        let (ready_sender, ready_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            ready_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
        });
        ready_receiver.recv().unwrap();
        assert!(require_single_threaded_process().is_err());
        release_sender.send(()).unwrap();
        thread.join().unwrap();
    }

    #[test]
    fn broker_nofile_limit_covers_bounded_udp_and_ipc_fds() {
        let limit = ensure_broker_nofile_limit().expect("RLIMIT_NOFILE must meet minimum");
        assert!(limit >= MIN_BROKER_NOFILE_LIMIT);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn broker_confinement_denies_files_processes_and_non_inet_sockets() {
        const CHILD_MARKER: &str = "CODEWIRE_TEST_EGRESS_BROKER_CONFINEMENT";
        if std::env::var_os(CHILD_MARKER).is_some() {
            lock_process_privileges().unwrap();
            // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
            // process's memory.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            install_deny_all_filesystem_domain().unwrap();
            handoff::install_broker_syscalls(false).unwrap();

            let path_error = std::fs::File::open("/etc/passwd").unwrap_err();
            assert_eq!(path_error.raw_os_error(), Some(libc::EACCES));
            assert_eq!(
                // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                // process's memory.
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            // Without a hand-off, no pair either.
            let mut pair = [-1; 2];
            assert_eq!(
                // SAFETY: `pair` is a live two-element `c_int` array, which is exactly what
                // socketpair writes when it succeeds.
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            assert_eq!(
                // SAFETY: the argument pointer is null with size 0, which the filter refuses
                // before the kernel would read it; nothing in this process is read or
                // written.
                unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            assert_eq!(
                // SAFETY: every pointer passed is null, which the filter refuses before the kernel
                // would read one (and the kernel refuses with EFAULT without it); nothing
                // in this process is read or written.
                unsafe {
                    libc::syscall(
                        libc::SYS_execve,
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<*const libc::c_char>(),
                        std::ptr::null::<*const libc::c_char>(),
                    )
                },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            assert_eq!(
                // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                // process's memory.
                unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            #[cfg(target_arch = "x86_64")]
            {
                assert_eq!(
                    // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                    // process's memory.
                    unsafe {
                        libc::syscall((0x4000_0000_u32 | libc::SYS_getpid as u32) as libc::c_long)
                    },
                    -1
                );
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }

            assert_eq!(
                // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                // process's memory.
                unsafe {
                    libc::socket(
                        libc::AF_INET,
                        libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                        libc::IPPROTO_ICMP,
                    )
                },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));

            for (socket_type, protocol) in [
                (libc::SOCK_STREAM, 0),
                (libc::SOCK_STREAM, libc::IPPROTO_TCP),
                (libc::SOCK_DGRAM, 0),
                (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
            ] {
                // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                // process's memory.
                let descriptor = unsafe {
                    libc::socket(
                        libc::AF_INET,
                        socket_type | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                        protocol,
                    )
                };
                assert!(
                    descriptor >= 0,
                    "inet socket: {}",
                    io::Error::last_os_error()
                );
                let address = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
                    },
                    sin_zero: [0; 8],
                };
                assert_eq!(
                    // SAFETY: `address` is a live `sockaddr_in` and the length passed is its exact
                    // size; bind only reads it.
                    unsafe {
                        libc::bind(
                            descriptor,
                            (&raw const address).cast::<libc::sockaddr>(),
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    },
                    0,
                    "loopback bind: {}",
                    io::Error::last_os_error()
                );
                // SAFETY: the test created these descriptors itself and no Rust value owns them,
                // so closing them here closes nothing else.
                unsafe {
                    libc::close(descriptor);
                }
            }
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("broker::tests::broker_confinement_denies_files_processes_and_non_inet_sockets")
            .arg("--nocapture")
            .env(CHILD_MARKER, "1")
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// With a hand-off the filter admits `socketpair(AF_UNIX, SOCK_STREAM)`
    /// and nothing else new: other pair shapes, Unix `socket()` and therefore
    /// any Unix `connect` stay refused, and TCP sockets still work (#3999).
    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_confinement_admits_only_a_unix_stream_pair() {
        const CHILD_MARKER: &str = "CODEWIRE_TEST_EGRESS_BROKER_HANDOFF_CONFINEMENT";
        if std::env::var_os(CHILD_MARKER).is_some() {
            lock_process_privileges().unwrap();
            install_deny_all_filesystem_domain().unwrap();
            handoff::install_broker_syscalls(true).unwrap();

            let mut pair = [-1; 2];
            assert_eq!(
                // SAFETY: `pair` is a live two-element `c_int` array, which is exactly what
                // socketpair writes when it succeeds.
                unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                        0,
                        pair.as_mut_ptr(),
                    )
                },
                0,
                "unix stream pair: {}",
                io::Error::last_os_error()
            );
            // SAFETY: the test created these descriptors itself and no Rust value owns them,
            // so closing them here closes nothing else.
            unsafe {
                libc::close(pair[0]);
                libc::close(pair[1]);
            }
            for (family, socket_type) in [
                (libc::AF_UNIX, libc::SOCK_DGRAM),
                (libc::AF_UNIX, libc::SOCK_SEQPACKET),
                (libc::AF_INET, libc::SOCK_STREAM),
            ] {
                assert_eq!(
                    // SAFETY: `pair` is a live two-element `c_int` array, which is exactly what
                    // socketpair writes when it succeeds.
                    unsafe { libc::socketpair(family, socket_type, 0, pair.as_mut_ptr()) },
                    -1
                );
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
            for socket_type in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
                // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
                // process's memory.
                assert_eq!(unsafe { libc::socket(libc::AF_UNIX, socket_type, 0) }, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
            // SAFETY: the call takes integer arguments and no pointer, so it cannot touch this
            // process's memory.
            let descriptor = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    libc::IPPROTO_TCP,
                )
            };
            assert!(
                descriptor >= 0,
                "inet socket: {}",
                io::Error::last_os_error()
            );
            // SAFETY: the test created these descriptors itself and no Rust value owns them,
            // so closing them here closes nothing else.
            unsafe {
                libc::close(descriptor);
            }
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("broker::tests::handoff_confinement_admits_only_a_unix_stream_pair")
            .arg("--nocapture")
            .env(CHILD_MARKER, "1")
            .status()
            .unwrap();
        assert!(status.success());
    }
}
