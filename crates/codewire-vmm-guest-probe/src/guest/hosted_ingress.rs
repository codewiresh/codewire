//! A standard Pod's ports in (#5602, cw-security's conditions). The Pod's
//! 7777 and 2222 reach the guest over two fixed vsock ports: 7781 joins the
//! hosted daemon's gRPC port in the workspace's network namespace, and 7782
//! joins the hosted daemon's SSH Unix socket held by guest PID 1 outside the
//! workspace container's mount namespace (#8544). The listeners exist only in
//! a standard Pod's boot, accept only the host CID, and refuse a connection
//! over [`HOSTED_INGRESS_MAX_JOINS`] rather than queue it. The guest's local
//! daemon and its `ForwardTcp`, which refuses the platform's own listeners,
//! are not involved.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio::sync::Semaphore;
use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener};

mod workload_log;
pub use workload_log::{report_boot_failure, send_boot_failure_to};

use crate::hosted_control::{
    HOSTED_DAEMON_GUEST_PORT, HOSTED_DAEMON_INGRESS_VSOCK_PORT, HOSTED_INGRESS_CONNECT,
    HOSTED_INGRESS_IDLE, HOSTED_INGRESS_MAX_JOINS, HOSTED_SSH_INGRESS_VSOCK_PORT, hosted_guest,
    join_until_idle,
};

/// Root-only directory in guest PID 1's mount namespace holding the hosted
/// SSH Unix listener (`0700`, owned by root, never bind-mounted into the
/// workspace container).
const HOSTED_SSH_DIR: &str = "/run/codewire/hosted/ssh";
/// Root-only Unix socket spliced from host-CID vsock `7782` to the hosted
/// daemon's inherited SSH listener (#8544).
const HOSTED_SSH_SOCKET_PATH: &str = "/run/codewire/hosted/ssh/ssh.sock";

/// Where one hosted vsock ingress port forwards its accepted connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IngressTarget {
    /// Loopback TCP port inside the workspace container's network namespace.
    WorkspaceLoopback(u16),
    /// Root-only Unix socket in guest PID 1's mount namespace.
    HostedSshUnix,
}

/// Each ingress port and the target it joins.
const INGRESS: [(u32, IngressTarget); 2] = [
    (
        HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        IngressTarget::WorkspaceLoopback(HOSTED_DAEMON_GUEST_PORT),
    ),
    (HOSTED_SSH_INGRESS_VSOCK_PORT, IngressTarget::HostedSshUnix),
];

/// Confidential guests expose only the control-plane daemon port over vsock;
/// SSH vsock ingress (`7782`) is never bound.
const CONFIDENTIAL_INGRESS: [(u32, IngressTarget); 1] = [(
    HOSTED_DAEMON_INGRESS_VSOCK_PORT,
    IngressTarget::WorkspaceLoopback(HOSTED_DAEMON_GUEST_PORT),
)];

fn ingress_ports(command_line: &str) -> &'static [(u32, IngressTarget)] {
    if super::confidential::is_confidential_cmdline(command_line) {
        &CONFIDENTIAL_INGRESS
    } else {
        &INGRESS
    }
}

/// Starts the hosted vsock ingress listeners on their own thread when a hosted
/// Pod's VMM booted the kernel, in either egress mode, and waits until they
/// listen; a local VM's boot opens none. Confidential guests omit SSH ingress.
pub(super) fn start(command_line: &str) -> Result<()> {
    if !hosted_guest(command_line) {
        return Ok(());
    }
    let ports = ingress_ports(command_line);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("codewire-hosted-ingress".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    // The waiting side reports the failure.
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                let mut listeners = Vec::with_capacity(ports.len());
                for &(vsock_port, target) in ports {
                    match VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, vsock_port)) {
                        Ok(listener) => listeners.push((listener, target)),
                        Err(error) => {
                            // As above.
                            let _ = ready_tx.send(Err(error));
                            return;
                        }
                    }
                }
                // The receiver waits for exactly this one message.
                let _ = ready_tx.send(Ok(()));
                let served = listeners
                    .into_iter()
                    .map(|(listener, target)| tokio::spawn(serve(listener, target)));
                for port in served.collect::<Vec<_>>() {
                    // A listener ends only with the guest.
                    let _ = port.await;
                }
            });
        })
        .context("spawn the hosted ingress listeners")?;
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .context("wait for the hosted ingress listeners")??;
    Ok(())
}

async fn serve(listener: VsockListener, target: IngressTarget) {
    let joins = Arc::new(Semaphore::new(HOSTED_INGRESS_MAX_JOINS));
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            // An accept error such as EMFILE would otherwise spin.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        if !super::is_host_cid(peer.cid()) {
            continue;
        }
        // Over the cap the connection is refused, never queued.
        let Ok(permit) = Arc::clone(&joins).try_acquire_owned() else {
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            match target {
                IngressTarget::WorkspaceLoopback(port) => {
                    let Ok(Ok(workspace)) =
                        tokio::time::timeout(HOSTED_INGRESS_CONNECT, connect_in_workspace(port))
                            .await
                    else {
                        return;
                    };
                    // Either side closing, or an idle join, ends it.
                    let _ = join_until_idle(stream, workspace, HOSTED_INGRESS_IDLE).await;
                }
                IngressTarget::HostedSshUnix => {
                    let Ok(Ok(ssh)) = tokio::time::timeout(
                        HOSTED_INGRESS_CONNECT,
                        tokio::net::UnixStream::connect(HOSTED_SSH_SOCKET_PATH),
                    )
                    .await
                    else {
                        return;
                    };
                    // Either side closing, or an idle join, ends it.
                    let _ = join_until_idle(stream, ssh, HOSTED_INGRESS_IDLE).await;
                }
            }
        });
    }
}

/// A TCP connection to the workspace namespace's loopback `port`, made by a
/// thread of its own that enters that namespace, so no other thread's
/// namespace changes.
async fn connect_in_workspace(port: u16) -> std::io::Result<tokio::net::TcpStream> {
    let (sent, received) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("codewire-hosted-ingress-connect".to_owned())
        .spawn(move || {
            // The receiver has gone only if the connect timed out.
            let _ = sent.send(connect_from_workspace_namespace(port));
        })?;
    let stream = received
        .await
        .map_err(|_| std::io::Error::other("the workspace connect thread ended"))??;
    stream.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(stream)
}

fn connect_from_workspace_namespace(port: u16) -> std::io::Result<std::net::TcpStream> {
    let namespace = std::fs::File::open(super::NETWORK_NAMESPACE_PATH)?;
    // SAFETY: a valid descriptor of a network namespace file; this thread is
    // its own and ends after this one connection.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let stream = std::net::TcpStream::connect_timeout(
        &SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
        HOSTED_INGRESS_CONNECT,
    )?;
    // Disable Nagle on the guest loopback hop for SSH (:2222) and daemon gRPC
    // (:17777) so small frames never stall on delayed ACKs; failure only falls
    // back to default TCP pacing.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Guest init's own copy of the hosted daemon's gRPC listener, bound to the
/// workspace namespace's 127.0.0.1 without `SO_REUSEPORT` before the
/// container starts and held for the guest's whole life, so no workspace
/// process can ever bind that address. It is held, never accepted on or
/// polled: only the daemon, which inherits it, accepts, so no connection
/// lands anywhere else. A container restart gets this same descriptor.
static DAEMON_LISTENER: std::sync::OnceLock<std::net::TcpListener> = std::sync::OnceLock::new();
/// Guest init's own copy of the hosted daemon's SSH listener, bound to a
/// root-only Unix domain socket outside the workspace container's mount
/// namespace and held for the guest's whole life (#8544). Only the hosted
/// daemon inherits it and calls accept; only guest PID 1's vsock ingress
/// connects to it.
static SSH_LISTENER: std::sync::OnceLock<std::os::unix::net::UnixListener> =
    std::sync::OnceLock::new();

fn bind_root_only_ssh_socket(
    dir: &Path,
    socket_path: &Path,
) -> Result<std::os::unix::net::UnixListener> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create hosted SSH socket directory {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod hosted SSH socket directory {}", dir.display()))?;
    match std::fs::remove_file(socket_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!("remove stale hosted SSH socket {}", socket_path.display())
            });
        }
    }
    let listener = std::os::unix::net::UnixListener::bind(socket_path)
        .with_context(|| format!("bind hosted SSH socket {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod hosted SSH socket {}", socket_path.display()))?;
    Ok(listener)
}

/// Binds and holds the daemon's gRPC and SSH listeners in a standard Pod's
/// boot, once, and the pipe its output leaves the guest by.
pub(super) fn hold_daemon_listener(command_line: &str, uid: u32, gid: u32) -> Result<()> {
    if !hosted_guest(command_line) || DAEMON_LISTENER.get().is_some() {
        return Ok(());
    }
    workload_log::hold(command_line)?;
    if !super::confidential::is_confidential_cmdline(command_line) {
        let ssh_listener = bind_root_only_ssh_socket(
            Path::new(HOSTED_SSH_DIR),
            Path::new(HOSTED_SSH_SOCKET_PATH),
        )?;
        let _ = SSH_LISTENER.set(ssh_listener);
    }
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("codewire-hosted-listener".to_owned())
        .spawn(move || {
            let bound = std::fs::File::open(super::NETWORK_NAMESPACE_PATH).and_then(|namespace| {
                // SAFETY: as in `connect_from_workspace_namespace`.
                if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                std::net::TcpListener::bind(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    HOSTED_DAEMON_GUEST_PORT,
                ))
            });
            // The receiver waits for exactly this one message.
            let _ = sent.send(bound);
        })
        .context("spawn the hosted daemon listener thread")?;
    let listener = received
        .recv_timeout(std::time::Duration::from_secs(2))
        .context("wait for the hosted daemon listener")?
        .context("bind the hosted daemon listener in the workspace namespace")?;
    // A second call found it set above; the first set always succeeds.
    let _ = DAEMON_LISTENER.set(listener);
    verify_unbindable(uid, gid)
}

/// The held daemon gRPC listener's descriptor, which runc passes into the container.
pub(super) fn daemon_listener_fd() -> Option<std::os::fd::RawFd> {
    DAEMON_LISTENER.get().map(AsRawFd::as_raw_fd)
}

/// The held SSH Unix listener's descriptor, which runc passes into the container.
pub(super) fn ssh_listener_fd() -> Option<std::os::fd::RawFd> {
    SSH_LISTENER.get().map(AsRawFd::as_raw_fd)
}

/// Internal container-init environment variable describing the dense
/// `runc --preserve-fds` descriptor layout passed from guest PID 1.
/// Read and removed by `claim_container_listener()` before any child starts.
pub(super) const CONTAINER_FD_MAP_ENV: &str = "CODEWIRE_CONTAINER_FD_MAP";

/// First preserved descriptor number after `WORKSPACE_READY_FD` (3).
const FIRST_CONTAINER_FD: libc::c_int = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostedFdSlot {
    Daemon,
    Log,
    RootExec,
    Ssh,
    PlatformDial,
}

impl HostedFdSlot {
    const ALL: [Self; 5] = [
        Self::Daemon,
        Self::Log,
        Self::RootExec,
        Self::Ssh,
        Self::PlatformDial,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::Log => "log",
            Self::RootExec => "root_exec",
            Self::Ssh => "ssh",
            Self::PlatformDial => "platform_dial",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "daemon" => Some(Self::Daemon),
            "log" => Some(Self::Log),
            "root_exec" => Some(Self::RootExec),
            "ssh" => Some(Self::Ssh),
            "platform_dial" => Some(Self::PlatformDial),
            _ => None,
        }
    }
}

/// Dense descriptor layout written into the OCI container's `process.env` so
/// `runc --preserve-fds` never spans a closed hole that `runc`'s own internal
/// `open()` calls would fill and leak into the container.
pub(super) fn planned_hosted_fd_map(
    hosted_active: bool,
    allow_root: bool,
    is_confidential: bool,
    is_broker: bool,
) -> Option<String> {
    if !hosted_active {
        return None;
    }
    let active = [
        true,
        true,
        super::hosted::should_enable_root_exec_relay(allow_root, is_confidential),
        !is_confidential,
        is_broker,
    ];
    Some(format_dense_fd_map(active))
}

fn container_fd_map_for(fds: [Option<std::os::fd::RawFd>; 5]) -> Option<String> {
    let active = fds.map(|fd| fd.is_some());
    if !active.iter().any(|present| *present) {
        return None;
    }
    Some(format_dense_fd_map(active))
}

fn format_dense_fd_map(active: [bool; 5]) -> String {
    let mut next_fd = FIRST_CONTAINER_FD;
    let mut parts = Vec::with_capacity(HostedFdSlot::ALL.len());
    for (slot, present) in HostedFdSlot::ALL.into_iter().zip(active) {
        if present {
            parts.push(format!("{}={next_fd}", slot.as_str()));
            next_fd += 1;
        }
    }
    parts.join(",")
}

/// Ensures the descriptors actually opened before `runc run` match the dense
/// map written into `config.json`.
pub(super) fn verify_container_fd_plan(
    fds: [Option<std::os::fd::RawFd>; 5],
    hosted_active: bool,
    allow_root: bool,
    is_confidential: bool,
    is_broker: bool,
) -> Result<()> {
    let expected = planned_hosted_fd_map(hosted_active, allow_root, is_confidential, is_broker);
    let actual = container_fd_map_for(fds);
    anyhow::ensure!(
        actual == expected,
        "hosted container fd layout mismatch: planned {expected:?}, actual {actual:?}"
    );
    Ok(())
}

/// runc's `--preserve-fds`: the readiness channel (fd 3), followed by every
/// active hosted descriptor packed contiguously starting at fd 4 (zero gaps).
pub(super) fn preserved_fds() -> &'static str {
    preserved_fds_for(container_fds())
}

fn preserved_fds_for(fds: [Option<std::os::fd::RawFd>; 5]) -> &'static str {
    match fds.iter().flatten().count() {
        5 => "6",
        4 => "5",
        3 => "4",
        2 => "3",
        1 => "2",
        _ => "1",
    }
}

/// The descriptors runc passes after the readiness channel, in canonical order:
/// the held gRPC listener, the log pipe's write end, the root-exec token pipe,
/// the root-only SSH Unix listener, and the broker-mode platform-dial client.
pub(super) fn container_fds() -> [Option<std::os::fd::RawFd>; 5] {
    [
        daemon_listener_fd(),
        workload_log::writer_fd(),
        super::hosted::root_exec_relay::token_pipe_fd(),
        ssh_listener_fd(),
        super::hosted::platform_dial_relay::client_fd(),
    ]
}

/// Between fork and exec of runc: packs every `Some(fd)` in `fds` contiguously
/// into `4 .. 4 + count` with `FD_CLOEXEC` cleared so `runc --preserve-fds`
/// never sees a closed hole in its preserved range. Relocates any colliding
/// source descriptor in `4 .. 4 + count` first so an earlier `dup2` cannot
/// clobber a later source descriptor. Only async-signal-safe syscalls are
/// used. False on failure.
pub(super) fn place_container_fds(fds: [Option<std::os::fd::RawFd>; 5]) -> bool {
    let mut dense = [-1 as libc::c_int; 5];
    let mut count = 0usize;
    for fd in fds.into_iter().flatten() {
        dense[count] = fd;
        count += 1;
    }
    if count == 0 {
        return true;
    }
    let after_targets = FIRST_CONTAINER_FD + count as libc::c_int;
    for slot in &mut dense[..count] {
        let fd = *slot;
        if (FIRST_CONTAINER_FD..after_targets).contains(&fd) {
            // SAFETY: `fd` is an open descriptor; F_DUPFD_CLOEXEC is
            // async-signal-safe and ensures the temporary copy closes on exec.
            let relocated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, after_targets) };
            if relocated == -1 {
                return false;
            }
            *slot = relocated;
        }
    }
    for (idx, &src_fd) in dense[..count].iter().enumerate() {
        let target = FIRST_CONTAINER_FD + idx as libc::c_int;
        // SAFETY: dup2 and fcntl on open descriptors, async-signal-safe.
        if unsafe {
            libc::dup2(src_fd, target) == -1 || libc::fcntl(target, libc::F_SETFD, 0) == -1
        } {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ParsedContainerFdMap {
    daemon: Option<libc::c_int>,
    log: Option<libc::c_int>,
    root_exec: Option<libc::c_int>,
    ssh: Option<libc::c_int>,
    platform_dial: Option<libc::c_int>,
}

fn parse_container_fd_map(raw: &str) -> Result<ParsedContainerFdMap> {
    let mut parsed = ParsedContainerFdMap::default();
    let mut count = 0usize;
    for (expected_fd, entry) in (FIRST_CONTAINER_FD..).zip(raw.split(',')) {
        let (name, fd_str) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("malformed hosted container fd map entry {entry:?}"))?;
        let slot = HostedFdSlot::parse(name)
            .ok_or_else(|| anyhow::anyhow!("unknown hosted container fd slot {name:?}"))?;
        let fd: libc::c_int = fd_str
            .parse()
            .with_context(|| format!("invalid hosted container fd number for {name:?}"))?;
        anyhow::ensure!(
            fd == expected_fd && fd < FIRST_CONTAINER_FD + 5,
            "hosted container fd {name}={fd} is out of dense order (expected {expected_fd})"
        );
        count += 1;
        let target = match slot {
            HostedFdSlot::Daemon => &mut parsed.daemon,
            HostedFdSlot::Log => &mut parsed.log,
            HostedFdSlot::RootExec => &mut parsed.root_exec,
            HostedFdSlot::Ssh => &mut parsed.ssh,
            HostedFdSlot::PlatformDial => &mut parsed.platform_dial,
        };
        anyhow::ensure!(
            target.is_none(),
            "duplicate hosted container fd slot {name:?}"
        );
        *target = Some(fd);
    }
    anyhow::ensure!(
        count > 0 && parsed.daemon.is_some(),
        "hosted container fd map must name the daemon listener"
    );
    Ok(parsed)
}

/// Inside the container: the descriptors runc passed contiguously starting at
/// fd 4, identified by `CODEWIRE_CONTAINER_FD_MAP` in `config.json`, each
/// moved to a close-on-exec descriptor that no process the container init
/// starts inherits, save the hosted workload.
static CONTAINER_LISTENER: std::sync::OnceLock<std::os::fd::OwnedFd> = std::sync::OnceLock::new();
static CONTAINER_LOG: std::sync::OnceLock<std::os::fd::OwnedFd> = std::sync::OnceLock::new();
static CONTAINER_ROOT_EXEC_TOKEN: std::sync::OnceLock<std::os::fd::OwnedFd> =
    std::sync::OnceLock::new();
static CONTAINER_SSH_LISTENER: std::sync::OnceLock<std::os::fd::OwnedFd> =
    std::sync::OnceLock::new();
static CONTAINER_PLATFORM_DIAL: std::sync::OnceLock<std::os::fd::OwnedFd> =
    std::sync::OnceLock::new();

pub(super) fn claim_container_listener() -> Result<bool> {
    let Some(raw) = std::env::var_os(CONTAINER_FD_MAP_ENV) else {
        return Ok(false);
    };
    // SAFETY: called during single-threaded container PID 1 init before
    // spawning any threads or child processes.
    unsafe { std::env::remove_var(CONTAINER_FD_MAP_ENV) };
    let raw = raw
        .into_string()
        .map_err(|_| anyhow::anyhow!("{CONTAINER_FD_MAP_ENV} is not valid UTF-8"))?;
    let map = parse_container_fd_map(&raw)?;

    let daemon_fd = map
        .daemon
        .ok_or_else(|| anyhow::anyhow!("hosted container fd map missing daemon listener"))?;
    let listener = claim_inherited(daemon_fd)
        .context("move the hosted daemon listener")?
        .ok_or_else(|| anyhow::anyhow!("hosted daemon listener fd {daemon_fd} is not open"))?;
    // Claimed once per container start; a second set changes nothing.
    let _ = CONTAINER_LISTENER.set(listener);

    if let Some(fd) = map.log {
        let log = claim_inherited(fd)
            .context("move the hosted daemon's log pipe")?
            .ok_or_else(|| anyhow::anyhow!("hosted daemon log fd {fd} is not open"))?;
        let _ = CONTAINER_LOG.set(log);
    }
    if let Some(fd) = map.root_exec {
        let token = claim_inherited(fd)
            .context("move the hosted daemon's root-exec token pipe")?
            .ok_or_else(|| anyhow::anyhow!("hosted root-exec token fd {fd} is not open"))?;
        let _ = CONTAINER_ROOT_EXEC_TOKEN.set(token);
    }
    if let Some(fd) = map.ssh {
        let ssh_listener = claim_inherited(fd)
            .context("move the hosted daemon's SSH Unix listener")?
            .ok_or_else(|| anyhow::anyhow!("hosted SSH listener fd {fd} is not open"))?;
        let _ = CONTAINER_SSH_LISTENER.set(ssh_listener);
    }
    if let Some(fd) = map.platform_dial {
        let platform_dial = claim_inherited(fd)
            .context("move the hosted daemon's platform-dial channel")?
            .ok_or_else(|| anyhow::anyhow!("hosted platform-dial fd {fd} is not open"))?;
        let _ = CONTAINER_PLATFORM_DIAL.set(platform_dial);
    }
    Ok(true)
}

/// Descriptor `fd`, if runc passed it, moved to a close-on-exec descriptor
/// above all fixed workload handoff descriptors (9, 10, 11 and 12).
fn claim_inherited(fd: std::os::fd::RawFd) -> Result<Option<std::os::fd::OwnedFd>> {
    // SAFETY: F_GETFD on a descriptor number only reads its flags.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Ok(None);
    }
    // SAFETY: `fd` is open, and runc passed it to this PID 1 alone.
    let inherited = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let moved = rustix::io::fcntl_dupfd_cloexec(&inherited, 13)?;
    drop(inherited);
    Ok(Some(moved))
}

/// The hosted workload's stdout or stderr: the log pipe when `listener` is
/// set, which only the workload's spawn passes, and nothing otherwise.
pub(super) fn workload_output(listener: Option<std::os::fd::RawFd>) -> std::process::Stdio {
    listener
        .and(CONTAINER_LOG.get())
        .and_then(|log| log.try_clone().ok())
        .map_or_else(std::process::Stdio::null, std::process::Stdio::from)
}

pub(super) fn container_listener_fd() -> Option<std::os::fd::RawFd> {
    CONTAINER_LISTENER.get().map(AsRawFd::as_raw_fd)
}

pub(super) fn recent_workload_log_lines() -> Vec<String> {
    workload_log::recent_lines()
}

pub(super) fn container_root_exec_token_fd() -> Option<std::os::fd::RawFd> {
    CONTAINER_ROOT_EXEC_TOKEN.get().map(AsRawFd::as_raw_fd)
}

pub(super) fn container_ssh_listener_fd() -> Option<std::os::fd::RawFd> {
    CONTAINER_SSH_LISTENER.get().map(AsRawFd::as_raw_fd)
}

pub(super) fn container_platform_dial_fd() -> Option<std::os::fd::RawFd> {
    CONTAINER_PLATFORM_DIAL.get().map(AsRawFd::as_raw_fd)
}

/// The binds a workspace process could try on `address`: plain, with
/// `SO_REUSEADDR`, with `SO_REUSEPORT`, and with both. Each must fail with
/// `EADDRINUSE`.
fn refuses_every_bind(address: SocketAddrV4) -> Result<()> {
    let raw = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET)?,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*address.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    let option_length = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?;
    let address_length = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>())?;
    for (reuse_address, reuse_port) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        // SAFETY: a socket this function owns and closes, with live,
        // correctly sized option values and address.
        let error = unsafe {
            let socket = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            anyhow::ensure!(socket >= 0, "create a bind-check socket");
            for (option, value) in [
                (libc::SO_REUSEADDR, reuse_address),
                (libc::SO_REUSEPORT, reuse_port),
            ] {
                let value: libc::c_int = value;
                let set = libc::setsockopt(
                    socket,
                    libc::SOL_SOCKET,
                    option,
                    std::ptr::from_ref(&value).cast(),
                    option_length,
                );
                if set != 0 {
                    libc::close(socket);
                    anyhow::bail!("set a bind-check socket option");
                }
            }
            let bound = libc::bind(socket, std::ptr::from_ref(&raw).cast(), address_length);
            let error = std::io::Error::last_os_error().raw_os_error();
            libc::close(socket);
            (bound, error)
        };
        anyhow::ensure!(
            error == (-1, Some(libc::EADDRINUSE)),
            "{address} accepted a bind with SO_REUSEADDR={reuse_address} SO_REUSEPORT={reuse_port}"
        );
    }
    Ok(())
}

/// `hosted-listener-check`: run as the workspace's uid inside its network
/// namespace, it proves no workspace process can bind the daemon's address
/// while guest init holds it.
pub fn run_listener_check() -> Result<()> {
    refuses_every_bind(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        HOSTED_DAEMON_GUEST_PORT,
    ))
}

/// Runs `hosted-listener-check` as `uid`:`gid` in the workspace namespace and
/// requires it to pass, so the held listener's guarantee is checked at
/// every boot, against root's own listener.
fn verify_unbindable(uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    let namespace = std::fs::File::open(super::NETWORK_NAMESPACE_PATH)
        .context("open the workspace namespace for the listener check")?;
    let namespace_fd = namespace.as_raw_fd();
    let mut command = std::process::Command::new(super::INIT_PATH);
    command
        .arg("hosted-listener-check")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if libc::setns(namespace_fd, libc::CLONE_NEWNET) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let status = command.status().context("run the hosted listener check")?;
    drop(namespace);
    anyhow::ensure!(
        status.success(),
        "the workspace uid could bind the hosted daemon's address; refusing to start"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The claim the held listener rests on, as one uid: while a listener
    /// without `SO_REUSEPORT` holds an address, no other socket can bind it.
    /// `hosted-listener-check` repeats this at every boot as the workspace's
    /// uid against root's listener.
    #[test]
    fn a_held_listener_refuses_every_other_bind_of_its_address() {
        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = held.local_addr().unwrap() else {
            unreachable!("bound to an IPv4 address")
        };
        refuses_every_bind(address).unwrap();
        drop(held);
        // Without a holder the same attempt binds, so the check can fail.
        assert!(refuses_every_bind(address).is_err());
    }

    #[test]
    fn a_local_vms_boot_opens_neither_ingress_port() {
        hold_daemon_listener("console=ttyS0 rdinit=/init panic=-1", 1000, 1000).unwrap();
        assert_eq!(daemon_listener_fd(), None);
        assert_eq!(ssh_listener_fd(), None);
        assert_eq!(preserved_fds(), "1");
        // Without the parameter `start` returns before it binds anything.
        start("console=ttyS0 rdinit=/init panic=-1").unwrap();
        for port in [
            HOSTED_DAEMON_INGRESS_VSOCK_PORT,
            HOSTED_SSH_INGRESS_VSOCK_PORT,
        ] {
            assert!(INGRESS.iter().any(|(ingress, _)| *ingress == port));
        }
        assert_eq!(INGRESS[1].1, IngressTarget::HostedSshUnix);
    }

    #[test]
    fn confidential_boot_omits_ssh_vsock_ingress() {
        let standard = ingress_ports("console=ttyS0 codewire.hosted=1");
        assert_eq!(standard.len(), 2);
        assert!(
            standard
                .iter()
                .any(|(vsock, target)| *vsock == HOSTED_SSH_INGRESS_VSOCK_PORT
                    && *target == IngressTarget::HostedSshUnix)
        );

        let confidential = ingress_ports("console=ttyS0 codewire.hosted=1 codewire.confidential=1");
        assert_eq!(
            confidential,
            &[(
                HOSTED_DAEMON_INGRESS_VSOCK_PORT,
                IngressTarget::WorkspaceLoopback(HOSTED_DAEMON_GUEST_PORT),
            )]
        );
        assert!(
            !confidential
                .iter()
                .any(|(vsock, target)| *vsock == HOSTED_SSH_INGRESS_VSOCK_PORT
                    || *target == IngressTarget::HostedSshUnix)
        );
    }

    #[test]
    fn preserved_fds_packs_optional_descriptors_densely() {
        assert_eq!(preserved_fds_for([None, None, None, None, None]), "1");
        assert_eq!(preserved_fds_for([Some(10), None, None, None, None]), "2");
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), None, None, None]),
            "3"
        );
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), Some(12), None, None]),
            "4"
        );
        // Custom OCI image (no root_exec) without broker: daemon, log, ssh -> 4 preserved fds (3..=6).
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), None, Some(13), None]),
            "4"
        );
        // Custom OCI image (no root_exec) with broker: daemon, log, ssh, platform_dial -> 5 preserved fds (3..=7).
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), None, Some(13), Some(14)]),
            "5"
        );
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), Some(12), Some(13), None]),
            "5"
        );
        // Confidential VM with broker (no root_exec, no ssh): daemon, log, platform_dial -> 4 preserved fds (3..=6).
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), None, None, Some(14)]),
            "4"
        );
        assert_eq!(
            preserved_fds_for([Some(10), Some(11), Some(12), Some(13), Some(14)]),
            "6"
        );
    }

    #[test]
    fn planned_hosted_fd_map_matches_dense_slots_for_all_modes() {
        assert_eq!(planned_hosted_fd_map(false, false, false, false), None);
        assert_eq!(planned_hosted_fd_map(false, true, false, true), None);

        // Standard hosted workspace in broker mode (all 5 slots).
        assert_eq!(
            planned_hosted_fd_map(true, true, false, true).as_deref(),
            Some("daemon=4,log=5,root_exec=6,ssh=7,platform_dial=8")
        );
        // Custom OCI image without docker/systemd in broker mode (no root_exec; zero gaps).
        assert_eq!(
            planned_hosted_fd_map(true, false, false, true).as_deref(),
            Some("daemon=4,log=5,ssh=6,platform_dial=7")
        );
        // Confidential SEV-SNP VM in broker mode (no root_exec, no ssh; zero gaps).
        assert_eq!(
            planned_hosted_fd_map(true, true, true, true).as_deref(),
            Some("daemon=4,log=5,platform_dial=6")
        );
        // Non-broker custom OCI image.
        assert_eq!(
            planned_hosted_fd_map(true, false, false, false).as_deref(),
            Some("daemon=4,log=5,ssh=6")
        );
    }

    #[test]
    fn parse_container_fd_map_round_trips_and_rejects_sparse_or_malformed_maps() {
        let custom_oci = parse_container_fd_map("daemon=4,log=5,ssh=6,platform_dial=7").unwrap();
        assert_eq!(
            custom_oci,
            ParsedContainerFdMap {
                daemon: Some(4),
                log: Some(5),
                root_exec: None,
                ssh: Some(6),
                platform_dial: Some(7),
            }
        );

        let confidential = parse_container_fd_map("daemon=4,log=5,platform_dial=6").unwrap();
        assert_eq!(
            confidential,
            ParsedContainerFdMap {
                daemon: Some(4),
                log: Some(5),
                root_exec: None,
                ssh: None,
                platform_dial: Some(6),
            }
        );

        // Sparse gap at fd 6 must be rejected.
        assert!(parse_container_fd_map("daemon=4,log=5,ssh=7,platform_dial=8").is_err());
        // Duplicate slot or unknown slot must be rejected.
        assert!(parse_container_fd_map("daemon=4,daemon=5").is_err());
        assert!(parse_container_fd_map("daemon=4,bogus=5").is_err());
        // Missing daemon listener must be rejected.
        assert!(parse_container_fd_map("log=4,ssh=5").is_err());
        assert!(parse_container_fd_map("").is_err());
    }

    #[test]
    fn verify_container_fd_plan_detects_drift() {
        verify_container_fd_plan(
            [Some(10), Some(11), None, Some(13), Some(14)],
            true,
            false,
            false,
            true,
        )
        .unwrap();
        verify_container_fd_plan([None, None, None, None, None], false, false, false, false)
            .unwrap();
        assert!(
            verify_container_fd_plan(
                [Some(10), Some(11), Some(12), Some(13), Some(14)],
                true,
                false,
                false,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn bind_root_only_ssh_socket_sets_strict_permissions_and_accepts_connections() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("ssh");
        let sock = dir.join("ssh.sock");
        let listener = bind_root_only_ssh_socket(&dir, &sock).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let (_server, _) = listener.accept().unwrap();
        drop(client);
    }

    #[test]
    fn place_container_fds_packs_sparse_inputs_densely_and_avoids_target_collisions() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt as _;

        let (r0, mut w0) = UnixStream::pair().unwrap();
        let (r1, mut w1) = UnixStream::pair().unwrap();
        let (r3, mut w3) = UnixStream::pair().unwrap();
        let (r4, mut w4) = UnixStream::pair().unwrap();
        w0.write_all(b"daemon").unwrap();
        w1.write_all(b"log").unwrap();
        w3.write_all(b"ssh").unwrap();
        w4.write_all(b"dial").unwrap();
        drop((w0, w1, w3, w4));

        let fd0 = r0.as_raw_fd();
        let fd1 = r1.as_raw_fd();
        let fd3 = r3.as_raw_fd();
        let fd4 = r4.as_raw_fd();

        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "v4=$(cat <&4); v5=$(cat <&5); v6=$(cat <&6); v7=$(cat <&7); printf '%s:%s:%s:%s' \"$v4\" \"$v5\" \"$v6\" \"$v7\"",
        ]);
        // SAFETY: only async-signal-safe dup2/fcntl calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                // Stage source descriptors directly inside the target range 4..=7
                // in colliding order, with `root_exec` omitted (`None`), to prove
                // `place_container_fds` relocates collisions and packs densely into 4..=7.
                let s0 = libc::fcntl(fd0, libc::F_DUPFD_CLOEXEC, 16);
                let s1 = libc::fcntl(fd1, libc::F_DUPFD_CLOEXEC, 16);
                let s3 = libc::fcntl(fd3, libc::F_DUPFD_CLOEXEC, 16);
                let s4 = libc::fcntl(fd4, libc::F_DUPFD_CLOEXEC, 16);
                if s0 == -1 || s1 == -1 || s3 == -1 || s4 == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(s1, 4) == -1
                    || libc::dup2(s0, 5) == -1
                    || libc::dup2(s4, 6) == -1
                    || libc::dup2(s3, 7) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                if !place_container_fds([Some(5), Some(4), None, Some(7), Some(6)]) {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        drop((r0, r1, r3, r4));
        assert!(
            output.status.success(),
            "child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "daemon:log:ssh:dial"
        );
    }
}
