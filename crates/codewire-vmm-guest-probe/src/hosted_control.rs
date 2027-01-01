//! The hosted control channel between a `standard` Pod's runtime and its
//! guest (#5602).
//!
//! The runtime hands the guest the hosted daemon's settings once at boot, and
//! its rotating tokens at boot and again whenever the kubelet replaces one.
//! It is one direction: the host sends, and the guest only acknowledges;
//! nothing the guest writes is acted on by the host beyond the acknowledgement
//! (cw-security's conditions, `designs/vm-runtime-in-the-pod.md` section 2).
//!
//! Each connection is one exchange, as the checkpoint hook's is. The guest
//! sends a fresh challenge, the host sends one message MACed over it, and the
//! guest answers with one reply MACed over it too. The key is derived from the
//! boot's daemon token, VM id and generation, so a message made for one boot
//! is refused by any other.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// The guest's hosted control listener, for the host CID only.
pub const HOSTED_CONTROL_VSOCK_PORT: u32 = 7_780;

/// A standard Pod's ports in (#5602, cw-security's conditions): the guest
/// listens on these from the host CID only, in a guest-carried boot only, and
/// joins each connection to one fixed target in the workspace's network
/// namespace. The Pod's 7777 reaches the first, its 2222 the second.
pub const HOSTED_DAEMON_INGRESS_VSOCK_PORT: u32 = 7_781;
pub const HOSTED_SSH_INGRESS_VSOCK_PORT: u32 = 7_782;
/// The hosted daemon's gRPC port inside the guest's workspace namespace.
/// Guest port 7777 is the local daemon's, which no forwarder reaches.
pub const HOSTED_DAEMON_GUEST_PORT: u16 = 17_777;
/// At most this many joins at once per ingress port; a connection over the
/// cap is refused, not queued.
pub const HOSTED_INGRESS_MAX_JOINS: usize = 64;
/// The variable that tells a guest-carried daemon it inherited its gRPC
/// listener, and the descriptor that holds it. The guest sets it on the
/// workload alone, never from the Pod's settings.
pub const HOSTED_DAEMON_LISTENER_FD_ENV: &str = "CODEWIRE_WORKSPACE_SHIM_LISTEN_FD";
pub const HOSTED_DAEMON_LISTENER_FD: i32 = 9;
/// The variable that tells a guest-carried daemon it inherited its root-only
/// SSH Unix listener, and the descriptor that holds it. Guest PID 1 binds the
/// socket outside the workspace container's mount namespace so unprivileged
/// in-VM users and Docker containers cannot connect to it (#8544).
pub const HOSTED_SSH_LISTENER_FD_ENV: &str = "CODEWIRE_WORKSPACE_SSH_LISTEN_FD";
pub const HOSTED_SSH_LISTENER_FD: i32 = 11;
/// The variable that tells a broker-mode hosted daemon it inherited the
/// authenticated platform-dial control channel into guest PID 1's isolated
/// `/run/codewire/netns/platform` namespace, and the descriptor holding it
/// (#8581).
pub const HOSTED_PLATFORM_DIAL_FD_ENV: &str = "CODEWIRE_HOSTED_PLATFORM_DIAL_FD";
pub const HOSTED_PLATFORM_DIAL_FD: i32 = 12;
/// A join with no bytes either way for this long is closed.
pub const HOSTED_INGRESS_IDLE: std::time::Duration = std::time::Duration::from_secs(600);
/// How long a join waits to connect to its target.
pub const HOSTED_INGRESS_CONNECT: std::time::Duration = std::time::Duration::from_secs(5);
/// The hosted workload's output out (#5602): in a guest-carried boot the
/// guest connects to this host port and only writes; the Pod's runtime only
/// reads, and writes what it accepts to its own log as untrusted text.
pub const HOSTED_LOG_VSOCK_PORT: u32 = 7_783;
/// The longest line, in bytes, either side keeps; the rest of a longer line
/// is dropped and the line marked truncated.
pub const HOSTED_LOG_MAX_LINE: usize = 4_096;
/// A suspend asked for by the guest (#5529, `docs/dev/IDLE-STOP.md`,
/// "Suspend"): the guest connects to this host port and writes
/// [`HOSTED_SUSPEND_REQUEST`]; the Pod's runtime answers
/// [`HOSTED_SUSPEND_ACCEPTED`] or [`HOSTED_SUSPEND_REFUSED`] and, having
/// accepted, freezes the workload and pauses the VM. The guest can only ask
/// to be paused: nothing it sends resumes it.
pub const HOSTED_SUSPEND_VSOCK_PORT: u32 = 7_784;
pub const HOSTED_SUSPEND_REQUEST: &[u8; 8] = b"suspend\n";
/// Pauses the VM and captures a sealed live Cloud Hypervisor `vm.snapshot`
/// under `/state/runtime/vms/<vm>/checkpoints/snapshot` alongside
/// `/state/runtime/snapshot-checkpoint/{record.json,generation}` (#7242).
pub const HOSTED_SNAPSHOT_PAUSE_REQUEST: &[u8; 9] = b"snapshot\n";
/// Arms hibernate-on-SIGTERM in `pod-runtime` (`docs/dev/SANDBOX-SLEEP.md`, #6647).
pub const HOSTED_HIBERNATE_REQUEST: &[u8; 10] = b"hibernate\n";
/// Sent by a restored hosted daemon after its new `BindWorkspace` succeeds
/// (`docs/dev/SANDBOX-SLEEP.md`, "After a restore", #6647), telling
/// `pod-runtime` to open Pod ports `7777`/`2222` and delete the memory file.
pub const HOSTED_REBIND_COMPLETE_REQUEST: &[u8; 10] = b"rebind-ok\n";
/// Sent best-effort by a hosted daemon when `CODEWIRE_TAILNET_HOST_TERMINATED=true`
/// and `BindWorkspace` has succeeded, waking `pod-runtime`'s host-terminated
/// tailnet to fetch the bound access grant without polling while unbound.
pub const HOSTED_BOUND_REQUEST: &[u8; 6] = b"bound\n";
/// Local query handled by guest init's sleep-control relay (`sleep_relay`) to
/// check whether the connecting peer process sits inside the root-namespace
/// `/workload` freezer cgroup via `SO_PEERCRED` + `/proc/<pid>/cgroup`
/// (#5638, #6647). Needed when `CODEWIRE_WORKSPACE_INIT=systemd` unshares a
/// cgroup namespace and virtualizes the container's `/proc/self/cgroup`
/// freezer path to `/`. Never forwarded to the host vsock listener.
pub const HOSTED_CHECK_FROZEN_REQUEST: &[u8; 13] = b"check-frozen\n";
pub const HOSTED_SUSPEND_ACCEPTED: &[u8; 3] = b"ok\n";
pub const HOSTED_SUSPEND_REFUSED: &[u8; 3] = b"no\n";
/// Host-side vsock port for the `pod-runtime` sandbox API proxy (#6978,
/// `docs/dev/SANDBOX-API-AUTH.md`). Guest PID 1 splices `/codewire/run/cw-api.sock`
/// directly to this host port; workspace container seccomp keeps blocking
/// `AF_VSOCK`.
pub const HOSTED_API_PROXY_VSOCK_PORT: u32 = 7_785;
/// Maximum concurrent in-flight API proxy streams spliced from guest PID 1 to
/// host [`HOSTED_API_PROXY_VSOCK_PORT`].
pub const HOSTED_API_PROXY_MAX_CONNS: usize = 32;
/// Container-side Unix socket where guest init relays fixed sleep-control
/// requests to the host's [`HOSTED_SUSPEND_VSOCK_PORT`], so nothing inside the
/// workspace container needs `AF_VSOCK` (#5638).
pub const HOSTED_SLEEP_CONTROL_SOCKET_PATH: &str = "/run/codewire-hosted/sleep/control.sock";
/// Longest request line accepted on [`HOSTED_SUSPEND_VSOCK_PORT`].
pub const HOSTED_SLEEP_MAX_REQUEST_LEN: usize = 16;
/// How long either side waits for the other's part of a sleep control request.
pub const HOSTED_SUSPEND_EXCHANGE: std::time::Duration = std::time::Duration::from_secs(5);

/// The guest's side of a sleep control request: sends a fixed command through
/// guest init's Unix-socket relay at [`HOSTED_SLEEP_CONTROL_SOCKET_PATH`].
///
/// If the relay socket does not exist (`NotFound`), falls back to dialing
/// [`HOSTED_SUSPEND_VSOCK_PORT`] directly so an updated `cw` runtime asset
/// continues to work inside an older `pod-runtime` VM during rollout; on any
/// `pod-runtime` with the relay, `AF_VSOCK` is blocked by container seccomp.
#[cfg(target_os = "linux")]
async fn send_sleep_request(request: &[u8]) -> std::io::Result<bool> {
    match request_sleep_at(
        std::path::Path::new(HOSTED_SLEEP_CONTROL_SOCKET_PATH),
        request,
    )
    .await
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            request_sleep_vsock(request).await
        }
        other => other,
    }
}

#[cfg(target_os = "linux")]
async fn request_sleep_at(socket_path: &std::path::Path, request: &[u8]) -> std::io::Result<bool> {
    let exchange = async {
        let relay = tokio::net::UnixStream::connect(socket_path).await?;
        exchange_sleep_request(relay, request).await
    };
    tokio::time::timeout(HOSTED_SUSPEND_EXCHANGE, exchange)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(target_os = "linux")]
async fn request_sleep_vsock(request: &[u8]) -> std::io::Result<bool> {
    let exchange = async {
        let host = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(
            tokio_vsock::VMADDR_CID_HOST,
            HOSTED_SUSPEND_VSOCK_PORT,
        ))
        .await?;
        exchange_sleep_request(host, request).await
    };
    tokio::time::timeout(HOSTED_SUSPEND_EXCHANGE, exchange)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(target_os = "linux")]
async fn exchange_sleep_request<S>(mut stream: S, request: &[u8]) -> std::io::Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut answer = [0_u8; 3];
    stream.read_exact(&mut answer).await?;
    Ok(&answer == HOSTED_SUSPEND_ACCEPTED)
}

#[cfg(all(test, target_os = "linux"))]
async fn request_suspend_at(socket_path: &std::path::Path) -> std::io::Result<bool> {
    request_sleep_at(socket_path, HOSTED_SUSPEND_REQUEST).await
}

/// The guest's side of a suspend: asks the Pod's runtime (through guest init's
/// Unix-socket relay at [`HOSTED_SLEEP_CONTROL_SOCKET_PATH`]) to pause this
/// VM, and returns whether it accepted. On `true` the VM pauses straight after
/// the answer; the caller has already closed the connections whose far end
/// sends periodic traffic, so that traffic can't wake it.
#[cfg(target_os = "linux")]
pub async fn request_suspend() -> std::io::Result<bool> {
    send_sleep_request(HOSTED_SUSPEND_REQUEST).await
}

/// Asks the Pod's runtime to freeze, pause, and capture a live Cloud Hypervisor
/// `vm.snapshot` for an intercepted `standard` Sandbox snapshot (#7242).
#[cfg(target_os = "linux")]
pub async fn request_snapshot_pause() -> std::io::Result<bool> {
    send_sleep_request(HOSTED_SNAPSHOT_PAUSE_REQUEST).await
}

/// Asks the Pod's runtime to arm hibernate on the next SIGTERM (#6647).
#[cfg(target_os = "linux")]
pub async fn request_hibernate() -> std::io::Result<bool> {
    send_sleep_request(HOSTED_HIBERNATE_REQUEST).await
}

/// Tells the Pod's runtime that a restored hosted daemon has finished its new
/// `BindWorkspace`, so Pod ports `7777`/`2222` may open and the hibernate
/// memory file may be deleted (#6647).
#[cfg(target_os = "linux")]
pub async fn notify_rebind_complete() -> std::io::Result<bool> {
    send_sleep_request(HOSTED_REBIND_COMPLETE_REQUEST).await
}

/// Tells the Pod's runtime that the hosted daemon's `BindWorkspace` has
/// succeeded so the host-terminated tailnet can fetch the bound access grant.
#[cfg(target_os = "linux")]
pub async fn notify_bound() -> std::io::Result<bool> {
    send_sleep_request(HOSTED_BOUND_REQUEST).await
}

/// Joins two streams byte for byte until both directions have ended, or
/// until neither has carried a byte for `idle`. The ingress on both sides of
/// a standard Pod's ports uses it, the guest's and the Pod's.
#[cfg(target_os = "linux")]
pub async fn join_until_idle<A, B>(a: A, b: B, idle: std::time::Duration) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    join_until_idle_waking(a, b, idle, || std::future::ready(Ok(()))).await
}

/// Joins `a` and `b` byte for byte until both directions end or neither carries
/// a byte for `idle`, calling `on_a_bytes` before forwarding each chunk read
/// from `a` into `b`.
///
/// Host-side Pod ingress passes `Suspender::wake` here so inbound bytes on an
/// already-open connection (pooled preview `ForwardTcp`, long-lived SSH) wake a
/// VM suspended after the connection was accepted.
#[cfg(target_os = "linux")]
pub async fn join_until_idle_waking<A, B, W, Fut>(
    a: A,
    b: B,
    idle: std::time::Duration,
    on_a_bytes: W,
) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    W: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let both = async {
        tokio::try_join!(
            copy_noting_activity(&mut a_read, &mut b_write, &activity, on_a_bytes),
            copy_noting_activity(&mut b_read, &mut a_write, &activity, || {
                std::future::ready(Ok(()))
            }),
        )
    };
    let idle_out = async {
        loop {
            tokio::time::sleep(idle / 8).await;
            // A poisoned clock can only come from a panicked copy: end the join.
            if activity.lock().map_or(true, |last| last.elapsed() >= idle) {
                return;
            }
        }
    };
    tokio::select! {
        ended = both => ended.map(|_| ()),
        () = idle_out => Ok(()),
    }
}

/// Per-direction copy buffer for hosted vsock ingress relays. Matches Cloud
/// Hypervisor's 128 KiB vsock credit-update threshold to cut syscalls and
/// activity-lock churn by 8x while staying bounded at 16 MiB worst-case across
/// `HOSTED_INGRESS_MAX_JOINS` (64).
#[cfg(target_os = "linux")]
const JOIN_COPY_BUFFER_BYTES: usize = 128 * 1024;

#[cfg(target_os = "linux")]
async fn copy_noting_activity<R, W, F, Fut>(
    from: &mut R,
    to: &mut W,
    activity: &std::sync::Mutex<tokio::time::Instant>,
    mut before_write: F,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut buffer = vec![0_u8; JOIN_COPY_BUFFER_BYTES];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            return to.shutdown().await;
        }
        before_write().await?;
        to.write_all(&buffer[..read]).await?;
        if let Ok(mut last) = activity.lock() {
            *last = tokio::time::Instant::now();
        }
    }
}

/// The kernel command-line parameter a standard Pod's VMM boots its guest
/// with, and nothing else sets: the hosted daemon in that guest is
/// guest-carried, its platform dials leaving through the VM's own network
/// session and its workload's egress closed at the host end (#5602,
/// cw-security's conditions). Only the runtime's fixed VMM configuration
/// writes a kernel command line; no Pod spec, workload or setting reaches it.
pub const GUEST_CARRIED_PARAMETER: &str = "codewire.guest_carried=1";

/// Whether a kernel command line names [`GUEST_CARRIED_PARAMETER`] as one
/// whole parameter.
pub fn guest_carried(command_line: &str) -> bool {
    names(command_line, GUEST_CARRIED_PARAMETER)
}

/// The kernel command-line parameter a standard Pod's VMM boots a
/// broker-mode guest with, never beside [`GUEST_CARRIED_PARAMETER`] (#5602,
/// design: comment 130891). The hosted daemon in that guest runs hosted
/// broker mode unchanged: its workload's default route is the egress TUN the
/// guest's init makes, carried to `cw-egress` over a stream the daemon opens
/// with the Pod's own egress token. As with the other parameter, only the
/// runtime's fixed VMM configuration writes it.
pub const HOSTED_BROKER_PARAMETER: &str = "codewire.hosted_broker=1";

/// How a standard Pod's guest carries its workload's egress. The Pod's
/// `CODEWIRE_VM_EGRESS_MODE` chooses it on the host, and the kernel command
/// line carries it into the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedEgressMode {
    /// The workload has no egress; the daemon reaches only the platform
    /// peers, through the VM's own network session.
    GuestCarried,
    /// Hosted broker mode inside the VM.
    Broker,
}

impl HostedEgressMode {
    /// The one kernel command-line parameter that names this mode.
    pub fn parameter(self) -> &'static str {
        match self {
            Self::GuestCarried => GUEST_CARRIED_PARAMETER,
            Self::Broker => HOSTED_BROKER_PARAMETER,
        }
    }

    /// The mode a kernel command line names: none for a local VM's, and an
    /// error for one naming both, which no runtime writes.
    pub fn from_command_line(command_line: &str) -> Result<Option<Self>, HostedControlError> {
        match (
            guest_carried(command_line),
            names(command_line, HOSTED_BROKER_PARAMETER),
        ) {
            (false, false) => Ok(None),
            (true, false) => Ok(Some(Self::GuestCarried)),
            (false, true) => Ok(Some(Self::Broker)),
            (true, true) => Err(HostedControlError::InvalidContent),
        }
    }
}

/// Whether a standard Pod's VMM booted this kernel, in either mode.
pub fn hosted_guest(command_line: &str) -> bool {
    !matches!(HostedEgressMode::from_command_line(command_line), Ok(None))
}

/// The kernel command-line parameter enabling opt-in nested KVM (`/dev/kvm`,
/// `c 10:232`) inside the workspace container. Only written by the host VMM
/// when nested KVM is explicitly enabled for a non-confidential VM.
pub const NESTED_KVM_PARAMETER: &str = "codewire.nested_kvm=1";

/// Kernel command-line parameter that marks a confidential SEV-SNP guest.
const CONFIDENTIAL_PARAMETER: &str = "codewire.confidential=1";

/// Returns `true` only when the kernel command line explicitly enables nested
/// KVM and does not mark the guest as confidential SEV-SNP (fail-closed).
pub fn nested_kvm_from_command_line(command_line: &str) -> bool {
    names(command_line, NESTED_KVM_PARAMETER) && !names(command_line, CONFIDENTIAL_PARAMETER)
}

/// The kernel command-line parameters naming the workspace container's first
/// process in a standard Pod (`docs/dev/SYSTEMD-WORKSPACE.md`, "On the
/// `standard` profile", #5638; `docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
pub const HOSTED_WORKSPACE_INIT_IMAGE_PARAMETER: &str = "codewire.workspace_init=image";
pub const HOSTED_WORKSPACE_INIT_SYSTEMD_PARAMETER: &str = "codewire.workspace_init=systemd";
pub const HOSTED_WORKSPACE_INIT_AUTO_PARAMETER: &str = "codewire.workspace_init=auto";

/// How a standard Pod's guest runs the workspace container's first process.
/// The Pod's `CODEWIRE_WORKSPACE_INIT` chooses it on the host, and the kernel
/// command line carries it into the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedWorkspaceInit {
    /// Codewire's workspace init stays container PID 1 and runs the hosted
    /// daemon as a child.
    Image,
    /// The workspace container hands PID 1 over to `/sbin/init` (`systemd`) in
    /// a delegated cgroup v2 subtree, with `codewire-daemon.service` and
    /// `docker.service` masked and the hosted daemon run by guest init.
    Systemd,
    /// Inspect the unpacked OCI image lower root and OCI labels inside the
    /// guest to choose `Systemd` (when systemd workspace markers are present)
    /// or `Image` (for plain OCI images). Admitted only on arbitrary OCI
    /// `oci-pull` standard Pods; pre-built disks remain explicit `Image` or
    /// `Systemd`.
    Auto,
}

impl HostedWorkspaceInit {
    /// The one kernel command-line parameter that names this workspace init.
    pub fn parameter(self) -> &'static str {
        match self {
            Self::Image => HOSTED_WORKSPACE_INIT_IMAGE_PARAMETER,
            Self::Systemd => HOSTED_WORKSPACE_INIT_SYSTEMD_PARAMETER,
            Self::Auto => HOSTED_WORKSPACE_INIT_AUTO_PARAMETER,
        }
    }

    /// The workspace init a kernel command line names: none for a local VM's,
    /// and an error for one naming more than one mode, which no runtime writes.
    pub fn from_command_line(command_line: &str) -> Result<Option<Self>, HostedControlError> {
        match (
            names(command_line, HOSTED_WORKSPACE_INIT_IMAGE_PARAMETER),
            names(command_line, HOSTED_WORKSPACE_INIT_SYSTEMD_PARAMETER),
            names(command_line, HOSTED_WORKSPACE_INIT_AUTO_PARAMETER),
        ) {
            (false, false, false) => Ok(None),
            (true, false, false) => Ok(Some(Self::Image)),
            (false, true, false) => Ok(Some(Self::Systemd)),
            (false, false, true) => Ok(Some(Self::Auto)),
            _ => Err(HostedControlError::InvalidContent),
        }
    }
}

fn names(command_line: &str, parameter: &str) -> bool {
    command_line
        .split_ascii_whitespace()
        .any(|named| named == parameter)
}

/// Kernel command-line prefix for the unified single-disk layout on `standard`
/// Pods (`docs/dev/STANDARD-VM-DISK-LAYOUT.md`, #7265).
///
/// Format: `codewire.disk_layout=unified:<64-lowercase-hex-root-generation>`.
/// Only the host's fixed VMM configuration writes the kernel command line.
pub const DISK_LAYOUT_PARAMETER_PREFIX: &str = "codewire.disk_layout=";
pub const UNIFIED_DISK_LAYOUT_PARAMETER_PREFIX: &str = "codewire.disk_layout=unified:";

/// How a `standard` Pod's guest lays out its writable ext4 disk(s) (#7265).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostedDiskLayout {
    /// Legacy 3-disk layout: `CWSTATE1` (`/state`), `CWROOT1` (`/generation`),
    /// and optional `CWDOCKER1` (`/var/lib/docker`). Used by all local VMs and
    /// pre-existing 3-disk `standard` PVCs/snapshots/checkpoints.
    Legacy,
    /// Unified 1-disk layout: a single sparse ext4 `CWSTATE1` mounted at
    /// `/state`, with `/state/generations/<root_generation>` bind-mounted at
    /// `/generation` and `/state/docker` bind-mounted at `/var/lib/docker`
    /// when Docker is enabled.
    Unified { root_generation: String },
}

impl HostedDiskLayout {
    /// Constructs a validated unified disk layout for `root_generation`
    /// (64 lowercase hexadecimal characters).
    pub fn unified(root_generation: impl Into<String>) -> Result<Self, HostedControlError> {
        let root_generation = root_generation.into();
        if !is_valid_root_generation(&root_generation) {
            return Err(HostedControlError::InvalidContent);
        }
        Ok(Self::Unified { root_generation })
    }

    pub fn is_unified(&self) -> bool {
        matches!(self, Self::Unified { .. })
    }

    /// The kernel command-line parameter for this layout, or `None` for legacy.
    pub fn parameter(&self) -> Option<String> {
        match self {
            Self::Legacy => None,
            Self::Unified { root_generation } => Some(format!(
                "{UNIFIED_DISK_LAYOUT_PARAMETER_PREFIX}{root_generation}"
            )),
        }
    }

    /// Parses the disk layout from a kernel command line. Absent parameter
    /// selects [`Self::Legacy`]; duplicate or malformed `codewire.disk_layout=`
    /// tokens fail closed.
    pub fn from_command_line(command_line: &str) -> Result<Self, HostedControlError> {
        let mut found: Option<&str> = None;
        for token in command_line.split_ascii_whitespace() {
            if token.starts_with(DISK_LAYOUT_PARAMETER_PREFIX) {
                if found.is_some() {
                    return Err(HostedControlError::InvalidContent);
                }
                found = Some(token);
            }
        }
        let Some(token) = found else {
            return Ok(Self::Legacy);
        };
        let Some(generation) = token.strip_prefix(UNIFIED_DISK_LAYOUT_PARAMETER_PREFIX) else {
            return Err(HostedControlError::InvalidContent);
        };
        Self::unified(generation)
    }
}

fn is_valid_root_generation(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub const HOSTED_CHALLENGE_LEN: usize = 32;
pub const HOSTED_HELLO_LEN: usize = 40;
pub const HOSTED_REPLY_LEN: usize = 48;
/// Header length for a v2 hosted control reply carrying a `TokensAck` payload:
/// magic (8) + applied (2) + reserved (2) + payload_len (4).
pub const HOSTED_REPLY_ACK_HEADER_LEN: usize = 16;
/// Maximum JSON payload carried in a v2 hosted control reply (`TokensAck`).
pub const HOSTED_MAX_REPLY_PAYLOAD: usize = 4 * 1024;
/// Maximum TTL (in seconds) allowed on a `SignedInlineBinding`.
pub const MAX_INLINE_BINDING_TTL_SECS: i64 = 300;
/// Domain separation tag for `SignedInlineBinding` Ed25519 signatures.
pub const INLINE_BINDING_SIGNATURE_DOMAIN: &[u8] = b"codewire-inline-binding-v1\0";
/// A message's header before its payload: magic, kind, reserved, length.
pub const HOSTED_REQUEST_HEADER_LEN: usize = 16;
/// The largest payload: the settings with two roots bundles, or three tokens.
pub const HOSTED_MAX_PAYLOAD: usize = 256 * 1024;
const TAG_LEN: usize = 32;

/// The hosted daemon's environment, by the Kata template's names and no
/// other (cw-security's condition): the binding, the shim, the user, the Pod,
/// the host-terminated tailnet flag, and, with hosted egress, the platform
/// peers' addresses. Kind's test deployment alone sets the Codex sign-in check
/// period. `HOME` and `USER` stay accepted on the wire for Pod/restore
/// compatibility, while guest `container_plan` derives the daemon's `HOME`,
/// `USER`, `LOGNAME`, and `CODEWIRE_HOME_ROOT` from the validated
/// `WorkspacePlan` identity so arbitrary OCI images keep their uid-1000 home.
pub const HOSTED_ENVIRONMENT_NAMES: [&str; 16] = [
    "CODEWIRE_API_ADDR",
    "CODEWIRE_CLUSTER_DNS_IP",
    "CODEWIRE_CODEX_LOGIN_CHECK_PERIOD_SECONDS",
    "CODEWIRE_DERP_ADDR",
    "CODEWIRE_EGRESS_STREAM_ADDR",
    "CODEWIRE_INLINE_BINDING_PUBKEY",
    "CODEWIRE_MESH_ADDR",
    "CODEWIRE_POD_UID",
    "CODEWIRE_PREBOOT_STANDBY",
    "CODEWIRE_PREWARM_BROWSER",
    "CODEWIRE_TAILNET_HOST_TERMINATED",
    "CODEWIRE_WORKSPACE_BINDING_ADDR",
    "CODEWIRE_WORKSPACE_BINDING_URL",
    "CODEWIRE_WORKSPACE_SHIM_ADDR",
    "HOME",
    "USER",
];
const MAX_VALUE_BYTES: usize = 4096;
const MAX_FILES_PER_DIRECTORY: usize = 8;
const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;

const HELLO_MAGIC: &[u8; 8] = b"CWHCH1\0\0";
const REQUEST_MAGIC: &[u8; 8] = b"CWHCQ1\0\0";
const REPLY_MAGIC: &[u8; 8] = b"CWHCR1\0\0";
const REPLY_ACK_MAGIC: &[u8; 8] = b"CWHCR2\0\0";
const REPLY_RESUME_MAGIC: &[u8; 8] = b"CWHCR3\0\0";
const KEY_DOMAIN: &[u8] = b"codewire-hosted-control-v1\0";
const REQUEST_DOMAIN: &[u8] = b"codewire-hosted-control-request-v1\0";
const REPLY_DOMAIN: &[u8] = b"codewire-hosted-control-reply-v1\0";
const REPLY_ACK_DOMAIN: &[u8] = b"codewire-hosted-control-reply-v2\0";
const REPLY_RESUME_DOMAIN: &[u8] = b"codewire-hosted-control-reply-v3\0";

/// Wire message kind for [`HostedMessage::ResumeAndBind`].
pub const HOSTED_MESSAGE_KIND_RESUME_AND_BIND: u16 = 5;
/// Wire message kind for [`HostedMessage::AttachVolumes`].
pub const HOSTED_MESSAGE_KIND_ATTACH_VOLUMES: u16 = 6;
/// Wire message kind for [`HostedMessage::DetachVolumes`].
pub const HOSTED_MESSAGE_KIND_DETACH_VOLUMES: u16 = 7;
/// Wire message kind for [`HostedMessage::TrimFilesystems`].
pub const HOSTED_MESSAGE_KIND_TRIM_FILESYSTEMS: u16 = 8;
/// Wire message kind for [`HostedMessage::ResizeStateFilesystem`].
pub const HOSTED_MESSAGE_KIND_RESIZE_STATE_FILESYSTEM: u16 = 9;
/// Minimum target byte size accepted by [`HostedResizeStateFilesystem`] (1 GiB).
pub const MIN_RESIZE_STATE_FILESYSTEM_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum target byte size accepted by [`HostedResizeStateFilesystem`] (16 TiB).
pub const MAX_RESIZE_STATE_FILESYSTEM_BYTES: u64 = 16_384 * 1024 * 1024 * 1024;
/// Upper bound on the wall-clock budget for a single [`HostedTrimFilesystems`]
/// request (10 s).
pub const MAX_TRIM_FILESYSTEMS_BUDGET_MS: u64 = 10_000;
const TOKEN_MIN_LEN: usize = 32;
const TOKEN_MAX_LEN: usize = 512;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HostedControlError {
    #[error("the boot's daemon token is not a valid key source")]
    InvalidToken,
    #[error("the boot identity is not valid")]
    InvalidIdentity,
    #[error("a hosted control frame has the wrong length")]
    InvalidLength,
    #[error("a hosted control frame has the wrong magic")]
    InvalidMagic,
    #[error("a hosted control frame is malformed")]
    InvalidFraming,
    #[error("a hosted control frame is not authentic")]
    InvalidTag,
    #[error("a hosted control message names a setting, file or token it may not carry")]
    InvalidContent,
}

/// One boot's channel key: `HMAC-SHA256(token, domain ‖ vm_id ‖ generation)`.
#[derive(Clone)]
pub struct HostedControlKey([u8; 32]);

impl HostedControlKey {
    pub fn derive(token: &str, vm_id: Uuid, generation: u64) -> Result<Self, HostedControlError> {
        if !(TOKEN_MIN_LEN..=TOKEN_MAX_LEN).contains(&token.len())
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(HostedControlError::InvalidToken);
        }
        if vm_id.is_nil() || generation == 0 {
            return Err(HostedControlError::InvalidIdentity);
        }
        let mut mac = HmacSha256::new_from_slice(token.as_bytes())
            .map_err(|_| HostedControlError::InvalidToken)?;
        mac.update(KEY_DOMAIN);
        mac.update(vm_id.as_bytes());
        mac.update(&generation.to_le_bytes());
        Ok(Self(mac.finalize().into_bytes().into()))
    }

    fn mac(&self, domain: &[u8], challenge: &[u8; HOSTED_CHALLENGE_LEN]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(domain);
        mac.update(challenge);
        mac
    }
}

impl Drop for HostedControlKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// The guest's first frame on a connection: a fresh, non-zero challenge.
pub fn encode_hello(challenge: &[u8; HOSTED_CHALLENGE_LEN]) -> [u8; HOSTED_HELLO_LEN] {
    let mut bytes = [0_u8; HOSTED_HELLO_LEN];
    bytes[..8].copy_from_slice(HELLO_MAGIC);
    bytes[8..].copy_from_slice(challenge);
    bytes
}

pub fn decode_hello(bytes: &[u8]) -> Result<[u8; HOSTED_CHALLENGE_LEN], HostedControlError> {
    if bytes.len() != HOSTED_HELLO_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    if &bytes[..8] != HELLO_MAGIC {
        return Err(HostedControlError::InvalidMagic);
    }
    let challenge: [u8; HOSTED_CHALLENGE_LEN] = bytes[8..].try_into().expect("fixed challenge");
    if challenge.iter().all(|byte| *byte == 0) {
        return Err(HostedControlError::InvalidFraming);
    }
    Ok(challenge)
}

/// The messages the host sends over the authenticated hosted control channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostedMessage {
    /// Once per initial boot, before the workload starts.
    Settings(HostedSettings),
    /// At boot after the settings, after restore settings, and on token rotation.
    Tokens(HostedTokens),
    /// Once per hibernate restore, after `CheckpointAction::Resume` rotated
    /// the boot identity and before `CheckpointAction::Thaw` (#6647). Refused
    /// on a running boot.
    RestoreSettings(HostedSettings),
    /// Once per Phase 1 arbitrary-OCI pull VM (`Seed::for_oci_pull`): carries
    /// only the image reference, build id, Pod UID, egress stream address,
    /// optional cluster DNS IP for self-check, and the Pod's egress token.
    /// Never carries binding or credential tokens.
    OciPull(HostedOciPull),
    /// Atomic post-restore resume + settings + tokens + thaw handover (#8841),
    /// collapsing 4 serial vsock RPCs into 1 authenticated round-trip.
    /// Strictly refused in confidential SEV-SNP mode.
    ResumeAndBind(Box<HostedResumeAndBind>),
    /// Hotplug-mount persistent `virtio-blk` volumes (`CWVOL0..CWVOL3`) into a
    /// prebooted warm standby or restored golden VM (#8109).
    /// Strictly refused in confidential SEV-SNP mode.
    AttachVolumes(crate::volumes::HostedVolumeAttach),
    /// Sync and cleanly unmount persistent volumes prior to VMM teardown or
    /// reattach (#8109). Strictly refused in confidential SEV-SNP mode.
    DetachVolumes(crate::volumes::HostedVolumeDetach),
    /// Run a bounded, best-effort `syncfs` + `FITRIM` pass across writable
    /// guest mounts before sparse snapshot capture or idle suspend (#9045).
    /// Strictly refused in confidential SEV-SNP mode.
    TrimFilesystems(HostedTrimFilesystems),
    /// Expand the mounted `/state` (`CWSTATE1`) ext4 filesystem online after
    /// host-side Cloud Hypervisor `PUT /api/v1/vm.resize-disk` (#9109).
    /// Strictly refused in confidential SEV-SNP mode.
    ResizeStateFilesystem(HostedResizeStateFilesystem),
}

/// Online `/state` ext4 expansion request after host-side `vm.resize-disk` (#9109).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedResizeStateFilesystem {
    /// Expected minimum block-device size in bytes after `vm.resize-disk`
    /// (`1 GiB..=16 TiB`).
    pub target_bytes: u64,
}

impl HostedResizeStateFilesystem {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        if self.target_bytes < MIN_RESIZE_STATE_FILESYSTEM_BYTES
            || self.target_bytes > MAX_RESIZE_STATE_FILESYSTEM_BYTES
        {
            return Err(HostedControlError::InvalidContent);
        }
        Ok(())
    }
}

/// Bounded pre-capture / pre-suspend guest filesystem discard request (#9045).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedTrimFilesystems {
    /// Maximum wall-clock duration in milliseconds for the guest `FITRIM` pass
    /// (`1..=MAX_TRIM_FILESYSTEMS_BUDGET_MS`).
    pub budget_ms: u64,
}

impl HostedTrimFilesystems {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        if self.budget_ms == 0 || self.budget_ms > MAX_TRIM_FILESYSTEMS_BUDGET_MS {
            return Err(HostedControlError::InvalidContent);
        }
        Ok(())
    }
}

/// Atomic post-restore resume + settings + tokens + thaw payload (#8841).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedResumeAndBind {
    pub abi: u32,
    pub operation_id: Uuid,
    pub vm_id: Uuid,
    pub generation: u64,
    /// 64-byte lowercase-hex host entropy for CRNG reseed.
    pub host_entropy_hex: String,
    /// Host wall clock in nanoseconds since the Unix epoch.
    pub host_time_ns: u64,
    /// Optional new Pod settings (`RestoreSettings` on post-handover restore,
    /// `Settings` on pre-handover golden snapshot, or `None` on prebooted
    /// golden snapshot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<HostedSettings>,
    /// New Pod tokens (binding, credential, egress, optional inline binding).
    pub tokens: HostedTokens,
}

impl std::fmt::Debug for HostedResumeAndBind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostedResumeAndBind")
            .field("abi", &self.abi)
            .field("operation_id", &self.operation_id)
            .field("vm_id", &self.vm_id)
            .field("generation", &self.generation)
            .field("host_entropy_hex", &"[REDACTED]")
            .field("host_time_ns", &self.host_time_ns)
            .field("has_settings", &self.settings.is_some())
            .field("tokens", &self.tokens)
            .finish()
    }
}

impl Drop for HostedResumeAndBind {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.host_entropy_hex);
    }
}

impl HostedResumeAndBind {
    /// Encode raw 64-byte host entropy as 128 lowercase hex characters.
    pub fn encode_host_entropy(entropy: &[u8; crate::CHECKPOINT_HOST_ENTROPY_LEN]) -> String {
        let mut out = String::with_capacity(crate::CHECKPOINT_HOST_ENTROPY_LEN * 2);
        for byte in entropy {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Decode and validate the 64-byte host entropy array.
    pub fn decode_host_entropy(
        &self,
    ) -> Result<[u8; crate::CHECKPOINT_HOST_ENTROPY_LEN], HostedControlError> {
        if !is_lower_hex(
            &self.host_entropy_hex,
            crate::CHECKPOINT_HOST_ENTROPY_LEN * 2,
        ) {
            return Err(HostedControlError::InvalidContent);
        }
        let mut out = [0_u8; crate::CHECKPOINT_HOST_ENTROPY_LEN];
        let raw = self.host_entropy_hex.as_bytes();
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = decode_hex_nibble(raw[idx * 2]).ok_or(HostedControlError::InvalidContent)?;
            let lo =
                decode_hex_nibble(raw[idx * 2 + 1]).ok_or(HostedControlError::InvalidContent)?;
            *slot = (hi << 4) | lo;
        }
        if out.iter().all(|byte| *byte == 0) {
            return Err(HostedControlError::InvalidContent);
        }
        Ok(out)
    }

    pub fn validate(&self) -> Result<(), HostedControlError> {
        if !matches!(
            self.abi,
            crate::GUEST_CHECKPOINT_ABI | crate::GUEST_CHECKPOINT_THAW_CLOCK_ABI
        ) {
            return Err(HostedControlError::InvalidContent);
        }
        if self.operation_id.is_nil() || self.vm_id.is_nil() || self.generation == 0 {
            return Err(HostedControlError::InvalidIdentity);
        }
        let _ = self.decode_host_entropy()?;
        if self.host_time_ns == 0 {
            return Err(HostedControlError::InvalidContent);
        }
        if let Some(settings) = &self.settings {
            settings.validate()?;
        }
        self.tokens.validate()?;
        Ok(())
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Guest acknowledgement returned in a v3 reply (`CWHCR3`) to
/// [`HostedMessage::ResumeAndBind`] (#8841).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeAndBindReply {
    pub reseeded: bool,
    pub vmgenid_driver: bool,
    pub removed_logins: bool,
    pub clock_skew_ms: i64,
    #[serde(default)]
    pub tokens_ack: TokensAck,
}

impl ResumeAndBindReply {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        self.tokens_ack.validate()
    }
}

/// Phase 1 arbitrary-OCI pull parameters delivered once over the authenticated
/// hosted control channel to a `Seed::for_oci_pull` guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedOciPull {
    pub image_reference: String,
    pub build_id: String,
    pub pod_uid: Uuid,
    pub egress_stream_addr: String,
    #[serde(default)]
    pub cluster_dns_ip: Option<String>,
    pub egress_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_mirror_addr: Option<String>,
    /// When true, Phase-1 converts each OCI layer (or flattened upper-layer
    /// group, capped at <= 8 layers) into an opaque `.erofs` blob inside KVM
    /// and uploads cache-miss blobs to the host over `GUEST_EROFS_UPLOAD_VSOCK_PORT`.
    #[serde(default)]
    pub erofs_enabled: bool,
    /// Opaque 64-hex EROFS layer cache keys already sealed on the host; Phase-1
    /// skips downloading and converting any layer group whose key is present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_erofs_layers: Vec<String>,
}

impl Drop for HostedOciPull {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.egress_token);
    }
}

impl HostedOciPull {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        let bad = || HostedControlError::InvalidContent;
        if self.image_reference.is_empty()
            || self.image_reference.len() > 1024
            || self
                .image_reference
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(bad());
        }
        if crate::image_disk::parse_build_id_hex(&self.build_id).is_none() {
            return Err(bad());
        }
        if self.pod_uid.is_nil() {
            return Err(bad());
        }
        if self
            .egress_stream_addr
            .parse::<std::net::SocketAddrV4>()
            .is_err()
        {
            return Err(bad());
        }
        if let Some(dns) = self.cluster_dns_ip.as_deref()
            && dns.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err(bad());
        }
        if let Some(mirror) = self.oci_mirror_addr.as_deref() {
            let parsed: std::net::SocketAddrV4 = mirror.parse().map_err(|_| bad())?;
            let ip = *parsed.ip();
            if parsed.to_string() != mirror
                || parsed.port() == 0
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
            {
                return Err(bad());
            }
        }
        if self.egress_token.is_empty()
            || self.egress_token.len() > MAX_TOKEN_BYTES
            || !self
                .egress_token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            return Err(bad());
        }
        if self.cached_erofs_layers.len() > crate::erofs_layer::MAX_CACHED_EROFS_LAYERS_HINT
            || self
                .cached_erofs_layers
                .iter()
                .any(|key| !crate::erofs_layer::is_valid_layer_digest(key))
        {
            return Err(bad());
        }
        Ok(())
    }
}

/// Written by guest PID 1 to [`codewire_daemon_proto::HOSTED_DAEMON_RESTORE_SETTINGS_FILE`]
/// before thawing a restored `standard` workload (#6647), carrying the new
/// Pod's environment settings so the restored daemon re-binds as the new Pod.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreSettingsFile {
    pub restore_generation: u64,
    pub environment: BTreeMap<String, String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The hosted daemon's settings, read afresh from the Pod at every boot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedSettings {
    /// Only [`HOSTED_ENVIRONMENT_NAMES`].
    pub environment: BTreeMap<String, String>,
    /// The orchestration roots ConfigMap's files, mounted where the Kata Pod
    /// mounts them.
    pub binding_tls_roots: BTreeMap<String, String>,
    /// On local clusters only, the coordinator's extra roots.
    pub coordinator_extra_roots: BTreeMap<String, String>,
    /// Allow `systemd` and unbound zero-secret `cw-daemon` to pre-boot in a
    /// `metal-v2` warm standby before `HostedMessage::Tokens` arrives on claim
    /// (#8109). Forbidden in confidential SEV-SNP mode.
    #[serde(default, skip_serializing_if = "is_false")]
    pub preboot_without_tokens: bool,
    /// Optional persistent block volumes attached as extra `virtio-blk` disks
    /// (`CWVOL0..CWVOL3`) and bind-mounted into the workspace container.
    /// Forbidden in confidential SEV-SNP mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_mounts: Vec<crate::volumes::HostedVolumeMount>,
}

/// Control-plane signed inline workspace binding carried over
/// `HostedMessage::Tokens` on `metal-v2` warm claims (#8109).
///
/// Signed by orchestration's Ed25519 epoch authority and verified inside the
/// guest daemon against the immutable boot-time `CODEWIRE_INLINE_BINDING_PUBKEY`.
/// Bound cryptographically to `binding_token_sha256` (the per-VM binding token),
/// `migration_epoch`, and a short expiry window so a captured payload can never
/// be forged by the host worker or replayed onto another VM.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInlineBinding {
    pub environment_id: String,
    pub pod_uid: String,
    pub operation_generation: i64,
    pub daemon_credential: String,
    #[serde(default)]
    pub projection_selection_sha256: String,
    #[serde(default)]
    pub managed_credential_clients: String,
    #[serde(default)]
    pub working_directory: String,
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub interception: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_defaults: bool,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub defaults_environment: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_name: Option<String>,
    pub migration_epoch: u64,
    /// Lowercase hex SHA-256 of the per-VM `HostedTokens::binding` token.
    pub binding_token_sha256: String,
    pub issued_at_unix_secs: i64,
    pub expires_at_unix_secs: i64,
    /// Lowercase hex 64-byte Ed25519 signature over [`Self::canonical_signing_bytes`].
    pub signature_hex: String,
}

impl std::fmt::Debug for SignedInlineBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedInlineBinding")
            .field("environment_id", &self.environment_id)
            .field("pod_uid", &self.pod_uid)
            .field("operation_generation", &self.operation_generation)
            .field("daemon_credential", &"[REDACTED]")
            .field(
                "projection_selection_sha256",
                &self.projection_selection_sha256,
            )
            .field(
                "managed_credential_clients",
                &self.managed_credential_clients,
            )
            .field("working_directory", &self.working_directory)
            .field("server_url", &self.server_url)
            .field("interception", &self.interception)
            .field("has_defaults", &self.has_defaults)
            .field("defaults_environment_len", &self.defaults_environment.len())
            .field("has_git_identity", &self.git_email.is_some())
            .field("migration_epoch", &self.migration_epoch)
            .field("binding_token_sha256", &self.binding_token_sha256)
            .field("issued_at_unix_secs", &self.issued_at_unix_secs)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("signature_hex_len", &self.signature_hex.len())
            .finish()
    }
}

impl Drop for SignedInlineBinding {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.daemon_credential);
    }
}

/// Lowercase hex SHA-256 digest of a binding token for token fencing.
pub fn binding_token_sha256_hex(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

impl SignedInlineBinding {
    /// Canonical domain-separated signing transcript covering every binding
    /// field with length-prefixed encoding so fields can never collide.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(INLINE_BINDING_SIGNATURE_DOMAIN);
        push_str(&mut buf, &self.environment_id);
        push_str(&mut buf, &self.pod_uid);
        buf.extend_from_slice(&self.operation_generation.to_le_bytes());
        push_str(&mut buf, &self.daemon_credential);
        push_str(&mut buf, &self.projection_selection_sha256);
        push_str(&mut buf, &self.managed_credential_clients);
        push_str(&mut buf, &self.working_directory);
        push_str(&mut buf, &self.server_url);
        buf.push(u8::from(self.interception));
        buf.extend_from_slice(&self.migration_epoch.to_le_bytes());
        push_str(&mut buf, &self.binding_token_sha256);
        buf.extend_from_slice(&self.issued_at_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.expires_at_unix_secs.to_le_bytes());
        if self.has_defaults {
            buf.push(1);
            let env_len = u32::try_from(self.defaults_environment.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(&env_len.to_le_bytes());
            for (key, value) in &self.defaults_environment {
                push_str(&mut buf, key);
                push_str(&mut buf, value);
            }
            match (&self.git_email, &self.git_name) {
                (Some(email), Some(name)) => {
                    buf.push(1);
                    push_str(&mut buf, email);
                    push_str(&mut buf, name);
                }
                _ => buf.push(0),
            }
        }
        buf
    }

    /// Structural validation enforced on both wire encode/decode and before
    /// cryptographic signature verification.
    pub fn validate(&self) -> Result<(), HostedControlError> {
        let bad = || HostedControlError::InvalidContent;
        if Uuid::parse_str(&self.environment_id)
            .ok()
            .filter(|id| !id.is_nil() && id.to_string() == self.environment_id)
            .is_none()
        {
            return Err(bad());
        }
        if Uuid::parse_str(&self.pod_uid)
            .ok()
            .filter(|id| !id.is_nil() && id.to_string() == self.pod_uid)
            .is_none()
        {
            return Err(bad());
        }
        if self.operation_generation <= 0 || self.migration_epoch == 0 {
            return Err(bad());
        }
        if self.daemon_credential.is_empty()
            || self.daemon_credential.len() > MAX_TOKEN_BYTES
            || self
                .daemon_credential
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(bad());
        }
        if !self.projection_selection_sha256.is_empty()
            && !is_lower_hex(&self.projection_selection_sha256, 64)
        {
            return Err(bad());
        }
        if self.managed_credential_clients.len() > 1024
            || self
                .managed_credential_clients
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(bad());
        }
        if self.working_directory.len() > MAX_VALUE_BYTES
            || self
                .working_directory
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(bad());
        }
        if self.server_url.len() > 2048
            || self.server_url.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(bad());
        }
        if !self.has_defaults {
            if !self.defaults_environment.is_empty()
                || self.git_email.is_some()
                || self.git_name.is_some()
            {
                return Err(bad());
            }
        } else {
            if self.defaults_environment.len() > 256 {
                return Err(bad());
            }
            for (key, value) in &self.defaults_environment {
                if key.is_empty()
                    || key.len() > 256
                    || key == "CODEWIRE_HOME_ROOT"
                    || key
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte == b'=')
                    || value.len() > MAX_VALUE_BYTES
                    || value.bytes().any(|byte| byte == 0)
                {
                    return Err(bad());
                }
            }
            match (&self.git_email, &self.git_name) {
                (None, None) => {}
                (Some(email), Some(name)) => {
                    if email.is_empty()
                        || email.len() > 256
                        || email.bytes().any(|byte| byte.is_ascii_control())
                        || name.is_empty()
                        || name.len() > 256
                        || name.bytes().any(|byte| byte.is_ascii_control())
                    {
                        return Err(bad());
                    }
                }
                _ => return Err(bad()),
            }
        }
        if !is_lower_hex(&self.binding_token_sha256, 64) {
            return Err(bad());
        }
        let ttl = self
            .expires_at_unix_secs
            .checked_sub(self.issued_at_unix_secs)
            .ok_or_else(bad)?;
        if !(0..=MAX_INLINE_BINDING_TTL_SECS).contains(&ttl) {
            return Err(bad());
        }
        if !is_lower_hex(&self.signature_hex, 128) {
            return Err(bad());
        }
        Ok(())
    }
}

/// Embedded in guest PID 1 when it accepts `HostedTokens::target_state_disk_bytes`
/// and runs online `EXT4_IOC_RESIZE_FS` concurrently with inline workspace
/// binding during `HostedMessage::Tokens`. Host preflight reads this marker from
/// the admitted initramfs ELF without executing it so older initramfs images
/// (whose `HostedTokens` uses `deny_unknown_fields`) never receive the field.
pub const INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER: &[u8] = b"\0CWINLINERESIZEABI\0v=1\0";

/// Machine-readable capabilities advertised by `cw __hosted-capabilities` so
/// `cw-metal-worker` can verify the staged `pod-runtime` guest binary supports
/// async `WorkspaceAccess` grant fetch (#8707) before delivering a
/// [`SignedInlineBinding`] over vsock.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedGuestCapabilities {
    /// True when `cw __hosted-daemon` fetches the initial `WorkspaceAccess`
    /// grant asynchronously via `RefreshAccess` after accepting an inline
    /// vsock binding (#8707). Pre-#8707 binaries omit this capability and
    /// would otherwise enter SSH-only mode with no tailnet peer.
    #[serde(default)]
    pub inline_bind_async_access: bool,
    /// True when guest PID 1 accepts `HostedTokens::target_state_disk_bytes`
    /// and expands `/state` online via `EXT4_IOC_RESIZE_FS` concurrently with
    /// inline workspace binding during `HostedMessage::Tokens`, reporting
    /// completion via `TokensAck::state_filesystem_resized`.
    #[serde(default)]
    pub inline_state_disk_resize: bool,
}

/// Guest acknowledgement returned in a v2 reply (`CWHCR2`) to
/// `HostedMessage::Tokens` when the host carries a [`SignedInlineBinding`]
/// (#8109).
///
/// Intentionally omits `deny_unknown_fields` so `cw-metal-worker` stays
/// forward-compatible with newer guest/supervisor replies across rolling
/// upgrades and rollbacks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokensAck {
    /// True when the guest daemon verified and applied the inline workspace
    /// binding without needing a guest->orchestration `BindWorkspace` RPC.
    #[serde(default)]
    pub inline_bound: bool,
    /// Guest daemon's Ed25519 SSH host public key (`ssh-ed25519 <base64>`),
    /// generated and adopted during inline binding so orchestration can record
    /// it in TX1 without a separate `RecordHostKey` RPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_public_key_openssh: Option<String>,
    /// True when the guest's lockdown egress self-check already passed before
    /// claim.
    #[serde(default)]
    pub egress_self_check_passed: bool,
    /// True when `cw-daemon` accepted the binding and is transitioning to serve.
    #[serde(default)]
    pub daemon_bound: bool,
    /// Workspace defaults generation applied by `cw-daemon` during inline
    /// binding, folded into `POST /v1/vms` so orchestration skips a post-claim
    /// `GetHealth` daemon tunnel round-trip (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults_generation: Option<i64>,
    /// True when `cw-daemon` finished inline binding and is ready to serve
    /// (`GetHealth` would report `Ready`, #8109).
    #[serde(default)]
    pub daemon_ready: bool,
    /// True when the guest `cw-daemon` supports fetching its initial
    /// `WorkspaceAccess` grant asynchronously via `RefreshAccess` (#8707).
    #[serde(default)]
    pub async_access_supported: bool,
    /// True when guest PID 1 completed the requested inline `/state`
    /// filesystem expansion during `HostedMessage::Tokens`, allowing the
    /// host to skip a separate post-activate `ResizeStateFilesystem` RPC.
    /// Omitted on the wire when `false` for backward compatibility with
    /// older `cw-metal-worker` binaries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub state_filesystem_resized: bool,
}

impl TokensAck {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        if let Some(key) = self.host_public_key_openssh.as_deref()
            && (key.is_empty()
                || key.len() > 256
                || !key.starts_with("ssh-ed25519 ")
                || key.bytes().any(|byte| byte.is_ascii_control()))
        {
            return Err(HostedControlError::InvalidContent);
        }
        if let Some(generation) = self.defaults_generation
            && generation <= 0
        {
            return Err(HostedControlError::InvalidContent);
        }
        Ok(())
    }
}

/// Payload pushed by guest PID 1 over `/codewire/run/daemon/inline-bind.sock`
/// directly to `cw-daemon` so warm handover avoids tmpfs `sync_all()` and
/// polling loops (#8109).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineBindSocketPush {
    pub binding_token: String,
    pub inline_binding: SignedInlineBinding,
}

impl std::fmt::Debug for InlineBindSocketPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InlineBindSocketPush")
            .field("binding_token", &"<redacted>")
            .field("inline_binding", &self.inline_binding)
            .finish()
    }
}

impl Drop for InlineBindSocketPush {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.binding_token);
    }
}

/// File written atomically by `cw-daemon` inside `/codewire/run/daemon/` after
/// verifying and installing a [`SignedInlineBinding`] so guest PID 1 can
/// construct [`TokensAck`] (#8109).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineBindAckFile {
    pub environment_id: String,
    pub pod_uid: String,
    pub operation_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_public_key_openssh: Option<String>,
    #[serde(default)]
    pub egress_self_check_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults_generation: Option<i64>,
    #[serde(default)]
    pub daemon_ready: bool,
    #[serde(default)]
    pub async_access_supported: bool,
}

/// The tokens that cross into a standard guest, each Pod-bound and each
/// checked by the service it opens, never by anything the guest says
/// (cw-security, #5602 comments 130894 and 130903):
///
/// | Token | Audience | Mode | Checked by |
/// |---|---|---|---|
/// | `binding` | the workspace binding | both | orchestration's binding, by TokenReview and the live Pod |
/// | `credential` | the credential workspace | both, when set up | the credential service, by reviewed Pod UID |
/// | `egress` | `cw-egress` | broker only | `cw-egress`'s admission: this Pod's UID and address, on this node |
///
/// A guest-carried guest gets no egress token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedTokens {
    /// The Pod-bound token the daemon presents to the binding.
    pub binding: String,
    /// The credential workspace token, when the credential runtime is set up.
    pub credential: Option<String>,
    /// The Pod-bound `cw-egress` token a broker-mode daemon opens its egress
    /// stream with; absent in guest-carried mode.
    #[serde(default)]
    pub egress: Option<String>,
    /// Optional control-plane signed inline workspace binding (`metal-v2` warm
    /// claim fast path, #8109). Omitted on the wire when `None` for full
    /// compatibility with older guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_binding: Option<Box<SignedInlineBinding>>,
    /// Optional expected minimum `/state` (`CWSTATE1`) byte size after
    /// host-side `vm.resize-disk` so guest PID 1 can run online
    /// `EXT4_IOC_RESIZE_FS` concurrently with inline workspace binding during
    /// `HostedMessage::Tokens`. Omitted on the wire when `None` for backward
    /// compatibility with older guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_state_disk_bytes: Option<u64>,
}

impl HostedSettings {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        let bad = || HostedControlError::InvalidContent;
        for (name, value) in &self.environment {
            if !HOSTED_ENVIRONMENT_NAMES.contains(&name.as_str())
                || value.len() > MAX_VALUE_BYTES
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(bad());
            }
        }
        for files in [&self.binding_tls_roots, &self.coordinator_extra_roots] {
            if files.len() > MAX_FILES_PER_DIRECTORY {
                return Err(bad());
            }
            for (name, contents) in files {
                if !valid_file_name(name) || contents.len() > MAX_FILE_BYTES {
                    return Err(bad());
                }
            }
        }
        if crate::volumes::validate_volume_mounts(&self.volume_mounts).is_err() {
            return Err(bad());
        }
        Ok(())
    }
}

impl HostedTokens {
    pub fn validate(&self) -> Result<(), HostedControlError> {
        let valid = |token: &str| {
            !token.is_empty()
                && token.len() <= MAX_TOKEN_BYTES
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        };
        // Confidential SEV-SNP Pods mount no host binding token (`binding` is
        // empty on the wire; the guest fetches its per-boot binding secret
        // directly from Trustee KBS inside SEV-SNP RAM). Non-confidential
        // guests still enforce `!binding.is_empty()` in `HostedState::accept`.
        if (!self.binding.is_empty() && !valid(&self.binding))
            || [&self.credential, &self.egress]
                .into_iter()
                .any(|token| token.as_deref().is_some_and(|token| !valid(token)))
        {
            return Err(HostedControlError::InvalidContent);
        }
        if let Some(inline) = &self.inline_binding {
            if self.binding.is_empty() {
                return Err(HostedControlError::InvalidContent);
            }
            inline.validate()?;
            if inline.binding_token_sha256 != binding_token_sha256_hex(&self.binding) {
                return Err(HostedControlError::InvalidContent);
            }
        }
        if let Some(target_bytes) = self.target_state_disk_bytes {
            HostedResizeStateFilesystem { target_bytes }.validate()?;
        }
        Ok(())
    }
}

/// A ConfigMap key: what the kubelet would write as a file name.
fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

impl HostedMessage {
    fn kind(&self) -> u16 {
        match self {
            Self::Settings(_) => 1,
            Self::Tokens(_) => 2,
            Self::RestoreSettings(_) => 3,
            Self::OciPull(_) => 4,
            Self::ResumeAndBind(_) => HOSTED_MESSAGE_KIND_RESUME_AND_BIND,
            Self::AttachVolumes(_) => HOSTED_MESSAGE_KIND_ATTACH_VOLUMES,
            Self::DetachVolumes(_) => HOSTED_MESSAGE_KIND_DETACH_VOLUMES,
            Self::TrimFilesystems(_) => HOSTED_MESSAGE_KIND_TRIM_FILESYSTEMS,
            Self::ResizeStateFilesystem(_) => HOSTED_MESSAGE_KIND_RESIZE_STATE_FILESYSTEM,
        }
    }

    /// Peek the wire message kind from a validated header before checking the
    /// MAC (used by guest PID 1 to select the restored seed key for
    /// [`Self::ResumeAndBind`]). Nothing in the frame is trusted until
    /// [`Self::decode`] succeeds.
    pub fn peek_kind(header: &[u8]) -> Result<u16, HostedControlError> {
        let _ = Self::payload_len(header)?;
        Ok(u16::from_le_bytes(
            header[8..10].try_into().expect("fixed kind"),
        ))
    }

    /// The whole frame: header, payload and the tag over both.
    pub fn encode(
        &self,
        key: &HostedControlKey,
        challenge: &[u8; HOSTED_CHALLENGE_LEN],
    ) -> Result<Vec<u8>, HostedControlError> {
        let payload = match self {
            Self::Settings(settings) | Self::RestoreSettings(settings) => {
                settings.validate()?;
                serde_json::to_vec(settings)
            }
            Self::Tokens(tokens) => {
                tokens.validate()?;
                serde_json::to_vec(tokens)
            }
            Self::OciPull(pull) => {
                pull.validate()?;
                serde_json::to_vec(pull)
            }
            Self::ResumeAndBind(req) => {
                req.validate()?;
                serde_json::to_vec(req)
            }
            Self::AttachVolumes(attach) => {
                crate::volumes::validate_volume_attach(attach)
                    .map_err(|_| HostedControlError::InvalidContent)?;
                serde_json::to_vec(attach)
            }
            Self::DetachVolumes(detach) => {
                crate::volumes::validate_volume_detach(detach)
                    .map_err(|_| HostedControlError::InvalidContent)?;
                serde_json::to_vec(detach)
            }
            Self::TrimFilesystems(trim) => {
                trim.validate()?;
                serde_json::to_vec(trim)
            }
            Self::ResizeStateFilesystem(resize) => {
                resize.validate()?;
                serde_json::to_vec(resize)
            }
        }
        .map_err(|_| HostedControlError::InvalidContent)?;
        if payload.len() > HOSTED_MAX_PAYLOAD {
            return Err(HostedControlError::InvalidContent);
        }
        let length =
            u32::try_from(payload.len()).map_err(|_| HostedControlError::InvalidContent)?;
        let mut bytes = Vec::with_capacity(HOSTED_REQUEST_HEADER_LEN + payload.len() + TAG_LEN);
        bytes.extend_from_slice(REQUEST_MAGIC);
        bytes.extend_from_slice(&self.kind().to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&payload);
        let mut mac = key.mac(REQUEST_DOMAIN, challenge);
        mac.update(&bytes);
        bytes.extend_from_slice(&mac.finalize().into_bytes());
        Ok(bytes)
    }

    /// The payload's length from a frame's header, bounded, so a reader
    /// knows how much more to read before [`Self::decode`].
    pub fn payload_len(header: &[u8]) -> Result<usize, HostedControlError> {
        if header.len() != HOSTED_REQUEST_HEADER_LEN {
            return Err(HostedControlError::InvalidLength);
        }
        if &header[..8] != REQUEST_MAGIC {
            return Err(HostedControlError::InvalidMagic);
        }
        if header[10..12] != [0, 0] {
            return Err(HostedControlError::InvalidFraming);
        }
        let length = usize::try_from(u32::from_le_bytes(
            header[12..16].try_into().expect("fixed length"),
        ))
        .map_err(|_| HostedControlError::InvalidFraming)?;
        if length > HOSTED_MAX_PAYLOAD {
            return Err(HostedControlError::InvalidLength);
        }
        Ok(length)
    }

    /// Checks the tag before it parses anything, then the content.
    pub fn decode(
        bytes: &[u8],
        key: &HostedControlKey,
        challenge: &[u8; HOSTED_CHALLENGE_LEN],
    ) -> Result<Self, HostedControlError> {
        if bytes.len() < HOSTED_REQUEST_HEADER_LEN + TAG_LEN {
            return Err(HostedControlError::InvalidLength);
        }
        let length = Self::payload_len(&bytes[..HOSTED_REQUEST_HEADER_LEN])?;
        if bytes.len() != HOSTED_REQUEST_HEADER_LEN + length + TAG_LEN {
            return Err(HostedControlError::InvalidLength);
        }
        let (authenticated, tag) = bytes.split_at(bytes.len() - TAG_LEN);
        let mut mac = key.mac(REQUEST_DOMAIN, challenge);
        mac.update(authenticated);
        mac.verify_slice(tag)
            .map_err(|_| HostedControlError::InvalidTag)?;
        let payload = &authenticated[HOSTED_REQUEST_HEADER_LEN..];
        let kind = u16::from_le_bytes(bytes[8..10].try_into().expect("fixed kind"));
        let message = match kind {
            1 => Self::Settings(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            2 => Self::Tokens(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            3 => Self::RestoreSettings(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            4 => Self::OciPull(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            HOSTED_MESSAGE_KIND_RESUME_AND_BIND => Self::ResumeAndBind(Box::new(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            )),
            HOSTED_MESSAGE_KIND_ATTACH_VOLUMES => Self::AttachVolumes(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            HOSTED_MESSAGE_KIND_DETACH_VOLUMES => Self::DetachVolumes(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            HOSTED_MESSAGE_KIND_TRIM_FILESYSTEMS => Self::TrimFilesystems(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            HOSTED_MESSAGE_KIND_RESIZE_STATE_FILESYSTEM => Self::ResizeStateFilesystem(
                serde_json::from_slice(payload).map_err(|_| HostedControlError::InvalidContent)?,
            ),
            _ => return Err(HostedControlError::InvalidFraming),
        };
        match &message {
            Self::Settings(settings) | Self::RestoreSettings(settings) => settings.validate()?,
            Self::Tokens(tokens) => tokens.validate()?,
            Self::OciPull(pull) => pull.validate()?,
            Self::ResumeAndBind(req) => req.validate()?,
            Self::AttachVolumes(attach) => crate::volumes::validate_volume_attach(attach)
                .map_err(|_| HostedControlError::InvalidContent)?,
            Self::DetachVolumes(detach) => crate::volumes::validate_volume_detach(detach)
                .map_err(|_| HostedControlError::InvalidContent)?,
            Self::TrimFilesystems(trim) => trim.validate()?,
            Self::ResizeStateFilesystem(resize) => resize.validate()?,
        }
        Ok(message)
    }
}

/// The guest's answer: whether it applied the message, MACed over the same
/// challenge, so the host knows the guest it set up is the one that answered.
pub fn encode_reply(
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
    applied: bool,
) -> [u8; HOSTED_REPLY_LEN] {
    let mut bytes = [0_u8; HOSTED_REPLY_LEN];
    bytes[..8].copy_from_slice(REPLY_MAGIC);
    bytes[8..10].copy_from_slice(&u16::from(applied).to_le_bytes());
    let mut mac = key.mac(REPLY_DOMAIN, challenge);
    mac.update(&bytes[..16]);
    bytes[16..].copy_from_slice(&mac.finalize().into_bytes());
    bytes
}

/// Whether the guest applied the message; an unauthentic reply is an error.
pub fn decode_reply(
    bytes: &[u8],
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
) -> Result<bool, HostedControlError> {
    if bytes.len() != HOSTED_REPLY_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    if &bytes[..8] != REPLY_MAGIC {
        return Err(HostedControlError::InvalidMagic);
    }
    if bytes[10..16].iter().any(|byte| *byte != 0) {
        return Err(HostedControlError::InvalidFraming);
    }
    let mut mac = key.mac(REPLY_DOMAIN, challenge);
    mac.update(&bytes[..16]);
    mac.verify_slice(&bytes[16..])
        .map_err(|_| HostedControlError::InvalidTag)?;
    match u16::from_le_bytes(bytes[8..10].try_into().expect("fixed status")) {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(HostedControlError::InvalidFraming),
    }
}

/// Encodes a v2 hosted control reply (`CWHCR2`) carrying `applied` and a
/// [`TokensAck`] JSON payload, MACed over the exchange challenge.
pub fn encode_reply_with_ack(
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
    applied: bool,
    ack: &TokensAck,
) -> Result<Vec<u8>, HostedControlError> {
    ack.validate()?;
    let payload = serde_json::to_vec(ack).map_err(|_| HostedControlError::InvalidContent)?;
    if payload.len() > HOSTED_MAX_REPLY_PAYLOAD {
        return Err(HostedControlError::InvalidContent);
    }
    let length = u32::try_from(payload.len()).map_err(|_| HostedControlError::InvalidContent)?;
    let mut bytes = Vec::with_capacity(HOSTED_REPLY_ACK_HEADER_LEN + payload.len() + TAG_LEN);
    bytes.extend_from_slice(REPLY_ACK_MAGIC);
    bytes.extend_from_slice(&u16::from(applied).to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&payload);
    let mut mac = key.mac(REPLY_ACK_DOMAIN, challenge);
    mac.update(&bytes);
    bytes.extend_from_slice(&mac.finalize().into_bytes());
    Ok(bytes)
}

/// Inspects the first 16 bytes of a hosted control reply header and returns
/// `Ok(None)` for a v1 fixed-size (`CWHCR1`, 48-byte) reply or `Ok(Some(len))`
/// for a v2 (`CWHCR2`) reply with `len` payload bytes followed by the 32-byte
/// HMAC tag.
pub fn reply_ack_payload_len(header: &[u8]) -> Result<Option<usize>, HostedControlError> {
    if header.len() != HOSTED_REPLY_ACK_HEADER_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    if &header[..8] == REPLY_MAGIC {
        return Ok(None);
    }
    if &header[..8] != REPLY_ACK_MAGIC {
        return Err(HostedControlError::InvalidMagic);
    }
    if header[10..12] != [0, 0] {
        return Err(HostedControlError::InvalidFraming);
    }
    let length = usize::try_from(u32::from_le_bytes(
        header[12..16].try_into().expect("fixed length"),
    ))
    .map_err(|_| HostedControlError::InvalidFraming)?;
    if length > HOSTED_MAX_REPLY_PAYLOAD {
        return Err(HostedControlError::InvalidLength);
    }
    Ok(Some(length))
}

/// Decodes either a v1 (`CWHCR1`, returning `TokensAck::default()`) or a v2
/// (`CWHCR2`, verifying the HMAC before parsing [`TokensAck`]) reply frame.
pub fn decode_reply_with_ack(
    bytes: &[u8],
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
) -> Result<(bool, TokensAck), HostedControlError> {
    if bytes.len() < HOSTED_REPLY_ACK_HEADER_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    if &bytes[..8] == REPLY_MAGIC {
        let applied = decode_reply(bytes, key, challenge)?;
        return Ok((applied, TokensAck::default()));
    }
    let Some(length) = reply_ack_payload_len(&bytes[..HOSTED_REPLY_ACK_HEADER_LEN])? else {
        return Err(HostedControlError::InvalidMagic);
    };
    if bytes.len() != HOSTED_REPLY_ACK_HEADER_LEN + length + TAG_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    let (authenticated, tag) = bytes.split_at(bytes.len() - TAG_LEN);
    let mut mac = key.mac(REPLY_ACK_DOMAIN, challenge);
    mac.update(authenticated);
    mac.verify_slice(tag)
        .map_err(|_| HostedControlError::InvalidTag)?;
    let applied = match u16::from_le_bytes(bytes[8..10].try_into().expect("fixed status")) {
        0 => false,
        1 => true,
        _ => return Err(HostedControlError::InvalidFraming),
    };
    let ack: TokensAck = serde_json::from_slice(&authenticated[HOSTED_REPLY_ACK_HEADER_LEN..])
        .map_err(|_| HostedControlError::InvalidContent)?;
    ack.validate()?;
    Ok((applied, ack))
}

/// Encodes a v3 hosted control reply (`CWHCR3`) carrying `applied` and a
/// [`ResumeAndBindReply`] JSON payload, MACed over the exchange challenge.
pub fn encode_resume_and_bind_reply(
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
    applied: bool,
    reply: &ResumeAndBindReply,
) -> Result<Vec<u8>, HostedControlError> {
    reply.validate()?;
    let payload = serde_json::to_vec(reply).map_err(|_| HostedControlError::InvalidContent)?;
    if payload.len() > HOSTED_MAX_REPLY_PAYLOAD {
        return Err(HostedControlError::InvalidContent);
    }
    let length = u32::try_from(payload.len()).map_err(|_| HostedControlError::InvalidContent)?;
    let mut bytes = Vec::with_capacity(HOSTED_REPLY_ACK_HEADER_LEN + payload.len() + TAG_LEN);
    bytes.extend_from_slice(REPLY_RESUME_MAGIC);
    bytes.extend_from_slice(&u16::from(applied).to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&payload);
    let mut mac = key.mac(REPLY_RESUME_DOMAIN, challenge);
    mac.update(&bytes);
    bytes.extend_from_slice(&mac.finalize().into_bytes());
    Ok(bytes)
}

/// Inspects the first 16 bytes of a v3 (`CWHCR3`) reply header and returns its
/// bounded payload length.
pub fn reply_resume_payload_len(header: &[u8]) -> Result<usize, HostedControlError> {
    if header.len() != HOSTED_REPLY_ACK_HEADER_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    if &header[..8] != REPLY_RESUME_MAGIC {
        return Err(HostedControlError::InvalidMagic);
    }
    if header[10..12] != [0, 0] {
        return Err(HostedControlError::InvalidFraming);
    }
    let length = usize::try_from(u32::from_le_bytes(
        header[12..16].try_into().expect("fixed length"),
    ))
    .map_err(|_| HostedControlError::InvalidFraming)?;
    if length > HOSTED_MAX_REPLY_PAYLOAD {
        return Err(HostedControlError::InvalidLength);
    }
    Ok(length)
}

/// Decodes a v3 (`CWHCR3`) reply frame, verifying its HMAC before parsing
/// [`ResumeAndBindReply`].
pub fn decode_resume_and_bind_reply(
    bytes: &[u8],
    key: &HostedControlKey,
    challenge: &[u8; HOSTED_CHALLENGE_LEN],
) -> Result<(bool, ResumeAndBindReply), HostedControlError> {
    if bytes.len() < HOSTED_REPLY_ACK_HEADER_LEN + TAG_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    let length = reply_resume_payload_len(&bytes[..HOSTED_REPLY_ACK_HEADER_LEN])?;
    if bytes.len() != HOSTED_REPLY_ACK_HEADER_LEN + length + TAG_LEN {
        return Err(HostedControlError::InvalidLength);
    }
    let (authenticated, tag) = bytes.split_at(bytes.len() - TAG_LEN);
    let mut mac = key.mac(REPLY_RESUME_DOMAIN, challenge);
    mac.update(authenticated);
    mac.verify_slice(tag)
        .map_err(|_| HostedControlError::InvalidTag)?;
    let applied = match u16::from_le_bytes(bytes[8..10].try_into().expect("fixed status")) {
        0 => false,
        1 => true,
        _ => return Err(HostedControlError::InvalidFraming),
    };
    let reply: ResumeAndBindReply =
        serde_json::from_slice(&authenticated[HOSTED_REPLY_ACK_HEADER_LEN..])
            .map_err(|_| HostedControlError::InvalidContent)?;
    reply.validate()?;
    Ok((applied, reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(generation: u64) -> HostedControlKey {
        HostedControlKey::derive(&"t".repeat(64), Uuid::from_u128(7), generation).unwrap()
    }

    fn settings() -> HostedSettings {
        HostedSettings {
            environment: [
                ("CODEWIRE_POD_UID", "5f0c6a1e-0000-4000-8000-000000000001"),
                ("CODEWIRE_WORKSPACE_SHIM_ADDR", "0.0.0.0:7777"),
                ("HOME", "/home/codewire"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
            binding_tls_roots: [(
                "ca.crt".to_owned(),
                "-----BEGIN CERTIFICATE-----\n".to_owned(),
            )]
            .into_iter()
            .collect(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        }
    }

    fn tokens() -> HostedTokens {
        HostedTokens {
            binding: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln".to_owned(),
            credential: None,
            egress: Some("eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJlZ3Jlc3MifQ.c2ln".to_owned()),
            inline_binding: None,
            target_state_disk_bytes: None,
        }
    }

    #[test]
    fn a_kernel_command_line_names_one_hosted_mode_or_none() {
        let base = "console=ttyS0 rdinit=/init panic=-1";
        assert_eq!(HostedEgressMode::from_command_line(base), Ok(None));
        assert!(!hosted_guest(base));
        for mode in [HostedEgressMode::GuestCarried, HostedEgressMode::Broker] {
            let line = format!("{base} {}", mode.parameter());
            assert_eq!(HostedEgressMode::from_command_line(&line), Ok(Some(mode)));
            assert!(hosted_guest(&line));
        }
        // Only whole parameters count, and the two never stand together.
        for near in ["codewire.hosted_broker=10", "xcodewire.hosted_broker=1"] {
            assert_eq!(
                HostedEgressMode::from_command_line(&format!("{base} {near}")),
                Ok(None)
            );
        }
        let both = format!("{base} {GUEST_CARRIED_PARAMETER} {HOSTED_BROKER_PARAMETER}");
        assert_eq!(
            HostedEgressMode::from_command_line(&both),
            Err(HostedControlError::InvalidContent)
        );
        assert!(!guest_carried(&format!("{base} {HOSTED_BROKER_PARAMETER}")));
    }

    #[test]
    fn a_kernel_command_line_names_one_workspace_init_or_none() {
        let base = "console=ttyS0 rdinit=/init panic=-1";
        assert_eq!(HostedWorkspaceInit::from_command_line(base), Ok(None));
        for init in [
            HostedWorkspaceInit::Image,
            HostedWorkspaceInit::Systemd,
            HostedWorkspaceInit::Auto,
        ] {
            let line = format!("{base} {}", init.parameter());
            assert_eq!(
                HostedWorkspaceInit::from_command_line(&line),
                Ok(Some(init))
            );
        }
        for near in [
            "codewire.workspace_init=systemd2",
            "xcodewire.workspace_init=systemd",
            "codewire.workspace_init=Systemd",
            "codewire.workspace_init=Auto",
        ] {
            assert_eq!(
                HostedWorkspaceInit::from_command_line(&format!("{base} {near}")),
                Ok(None)
            );
        }
        for conflicting in [
            format!(
                "{base} {HOSTED_WORKSPACE_INIT_IMAGE_PARAMETER} {HOSTED_WORKSPACE_INIT_SYSTEMD_PARAMETER}"
            ),
            format!(
                "{base} {HOSTED_WORKSPACE_INIT_AUTO_PARAMETER} {HOSTED_WORKSPACE_INIT_SYSTEMD_PARAMETER}"
            ),
            format!(
                "{base} {HOSTED_WORKSPACE_INIT_AUTO_PARAMETER} {HOSTED_WORKSPACE_INIT_IMAGE_PARAMETER}"
            ),
        ] {
            assert_eq!(
                HostedWorkspaceInit::from_command_line(&conflicting),
                Err(HostedControlError::InvalidContent)
            );
        }
    }

    #[test]
    fn a_message_reaches_only_the_boot_and_challenge_it_was_made_for() {
        let challenge = [3_u8; HOSTED_CHALLENGE_LEN];
        for message in [
            HostedMessage::Settings(settings()),
            HostedMessage::Tokens(tokens()),
            HostedMessage::RestoreSettings(settings()),
        ] {
            let frame = message.encode(&key(1), &challenge).unwrap();
            assert_eq!(
                HostedMessage::decode(&frame, &key(1), &challenge).unwrap(),
                message
            );
            // Another boot, or a replay against a new challenge, is refused.
            assert_eq!(
                HostedMessage::decode(&frame, &key(2), &challenge),
                Err(HostedControlError::InvalidTag)
            );
            assert_eq!(
                HostedMessage::decode(&frame, &key(1), &[4_u8; HOSTED_CHALLENGE_LEN]),
                Err(HostedControlError::InvalidTag)
            );
            // Any flipped byte is refused before anything is parsed.
            for index in [8, HOSTED_REQUEST_HEADER_LEN + 1, frame.len() - 1] {
                let mut tampered = frame.clone();
                tampered[index] ^= 1;
                assert!(HostedMessage::decode(&tampered, &key(1), &challenge).is_err());
            }
        }
    }

    #[test]
    fn only_the_fixed_names_files_and_tokens_cross() {
        let challenge = [3_u8; HOSTED_CHALLENGE_LEN];
        let mut host_terminated = settings();
        host_terminated.environment.insert(
            "CODEWIRE_TAILNET_HOST_TERMINATED".to_owned(),
            "true".to_owned(),
        );
        assert!(
            HostedMessage::Settings(host_terminated)
                .encode(&key(1), &challenge)
                .is_ok()
        );
        let mut unknown = settings();
        unknown
            .environment
            .insert("CODEWIRE_ENVIRONMENT_ID".to_owned(), "x".to_owned());
        let mut control = settings();
        control
            .environment
            .insert("HOME".to_owned(), "/home\n/x".to_owned());
        let mut path = settings();
        path.binding_tls_roots
            .insert("../ca.crt".to_owned(), String::new());
        let mut hidden = settings();
        hidden
            .binding_tls_roots
            .insert(".hidden".to_owned(), String::new());
        for refused in [unknown, control, path, hidden] {
            assert_eq!(
                HostedMessage::Settings(refused).encode(&key(1), &challenge),
                Err(HostedControlError::InvalidContent)
            );
        }
        // Confidential SEV-SNP Pods carry an empty host `binding` token on the
        // wire (the guest obtains its attested binding secret directly from
        // Trustee KBS), while malformed binding tokens and empty egress tokens
        // remain refused.
        assert!(
            HostedMessage::Tokens(HostedTokens {
                binding: String::new(),
                ..tokens()
            })
            .encode(&key(1), &challenge)
            .is_ok()
        );
        for token in ["has space", &"a".repeat(MAX_TOKEN_BYTES + 1)] {
            assert_eq!(
                HostedMessage::Tokens(HostedTokens {
                    binding: token.to_owned(),
                    ..tokens()
                })
                .encode(&key(1), &challenge),
                Err(HostedControlError::InvalidContent)
            );
        }
        for token in ["", "has space", &"a".repeat(MAX_TOKEN_BYTES + 1)] {
            assert_eq!(
                HostedMessage::Tokens(HostedTokens {
                    egress: Some(token.to_owned()),
                    ..tokens()
                })
                .encode(&key(1), &challenge),
                Err(HostedControlError::InvalidContent)
            );
        }
    }

    #[test]
    fn an_oversized_frame_is_refused_from_its_header() {
        let mut header = [0_u8; HOSTED_REQUEST_HEADER_LEN];
        header[..8].copy_from_slice(REQUEST_MAGIC);
        header[12..16]
            .copy_from_slice(&u32::try_from(HOSTED_MAX_PAYLOAD + 1).unwrap().to_le_bytes());
        assert_eq!(
            HostedMessage::payload_len(&header),
            Err(HostedControlError::InvalidLength)
        );
    }

    #[test]
    fn the_reply_and_hello_are_bound_and_exact() {
        let challenge = [9_u8; HOSTED_CHALLENGE_LEN];
        assert_eq!(decode_hello(&encode_hello(&challenge)).unwrap(), challenge);
        assert_eq!(
            decode_hello(&encode_hello(&[0_u8; HOSTED_CHALLENGE_LEN])),
            Err(HostedControlError::InvalidFraming)
        );
        for applied in [true, false] {
            let reply = encode_reply(&key(1), &challenge, applied);
            assert_eq!(decode_reply(&reply, &key(1), &challenge).unwrap(), applied);
            assert_eq!(
                decode_reply(&reply, &key(2), &challenge),
                Err(HostedControlError::InvalidTag)
            );
        }
    }

    #[test]
    fn the_key_needs_a_real_token_and_identity() {
        assert!(HostedControlKey::derive("short", Uuid::from_u128(7), 1).is_err());
        assert!(HostedControlKey::derive(&"t".repeat(64), Uuid::nil(), 1).is_err());
        assert!(HostedControlKey::derive(&"t".repeat(64), Uuid::from_u128(7), 0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn request_suspend_uses_unix_socket_relay() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let socket_path = directory.path().join("control.sock");
        for (reply, expected) in [
            (HOSTED_SUSPEND_ACCEPTED, true),
            (HOSTED_SUSPEND_REFUSED, false),
        ] {
            let _ = std::fs::remove_file(&socket_path);
            let path = socket_path.clone();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&path).unwrap();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut request = [0_u8; HOSTED_SUSPEND_REQUEST.len()];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request, HOSTED_SUSPEND_REQUEST);
                    stream.write_all(reply).await.unwrap();
                    stream.flush().await.unwrap();
                });
                let accepted = request_suspend_at(&path).await.unwrap();
                assert_eq!(accepted, expected);
                server.await.unwrap();
            });
        }
    }

    #[test]
    fn oci_pull_message_round_trips_and_validates_fields() {
        let challenge = [0x42_u8; HOSTED_CHALLENGE_LEN];
        let pull = HostedOciPull {
            image_reference: "docker.io/library/alpine:3.21".to_owned(),
            build_id: "0123456789abcdef0123456789abcdef".to_owned(),
            pod_uid: Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888),
            egress_stream_addr: "10.96.0.10:8089".to_owned(),
            cluster_dns_ip: Some("10.96.0.10".to_owned()),
            egress_token: "eyJhbGciOiJSUzI1NiJ9.payload.sig".to_owned(),
            oci_mirror_addr: Some("10.44.0.50:5000".to_owned()),
            erofs_enabled: true,
            cached_erofs_layers: vec!["a".repeat(64)],
        };
        let frame = HostedMessage::OciPull(pull.clone())
            .encode(&key(1), &challenge)
            .unwrap();
        let decoded = HostedMessage::decode(&frame, &key(1), &challenge).unwrap();
        assert_eq!(decoded, HostedMessage::OciPull(pull.clone()));

        for bad_mirror in [
            "127.0.0.1:5000",
            "169.254.169.254:5000",
            "10.44.0.50:0",
            "zot.dev.svc:5000",
        ] {
            let mut bad = pull.clone();
            bad.oci_mirror_addr = Some(bad_mirror.to_owned());
            assert_eq!(
                HostedMessage::OciPull(bad).encode(&key(1), &challenge),
                Err(HostedControlError::InvalidContent),
                "{bad_mirror}"
            );
        }

        let mut bad_build = pull.clone();
        bad_build.build_id = "not-hex".to_owned();
        assert_eq!(
            HostedMessage::OciPull(bad_build).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        let mut bad_addr = pull.clone();
        bad_addr.egress_stream_addr = "not-an-addr".to_owned();
        assert_eq!(
            HostedMessage::OciPull(bad_addr).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        let mut empty_token = pull;
        empty_token.egress_token.clear();
        assert_eq!(
            HostedMessage::OciPull(empty_token).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn join_until_idle_waking_invokes_hook_on_inbound_bytes_only() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut client, host_a) = tokio::io::duplex(128);
            let (host_b, mut guest) = tokio::io::duplex(128);
            let wakes = Arc::new(AtomicUsize::new(0));
            let join = tokio::spawn({
                let wakes = Arc::clone(&wakes);
                async move {
                    join_until_idle_waking(
                        host_a,
                        host_b,
                        std::time::Duration::from_secs(5),
                        move || {
                            let wakes = Arc::clone(&wakes);
                            async move {
                                wakes.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            }
                        },
                    )
                    .await
                }
            });

            // Guest -> client traffic never invokes the inbound wake hook.
            guest.write_all(b"hi").await.unwrap();
            let mut from_guest = [0_u8; 2];
            client.read_exact(&mut from_guest).await.unwrap();
            assert_eq!(&from_guest, b"hi");
            assert_eq!(wakes.load(Ordering::SeqCst), 0);

            // Each inbound chunk from client -> guest invokes the wake hook before forwarding.
            client.write_all(b"one").await.unwrap();
            let mut buf = [0_u8; 3];
            guest.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"one");
            assert_eq!(wakes.load(Ordering::SeqCst), 1);

            client.write_all(b"two").await.unwrap();
            guest.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"two");
            assert_eq!(wakes.load(Ordering::SeqCst), 2);

            drop(client);
            drop(guest);
            join.await.unwrap().unwrap();
        });
    }

    #[test]
    fn hosted_disk_layout_round_trips_and_fails_closed_on_malformed_or_duplicate_tokens() {
        let gen_a = "a".repeat(64);
        assert_eq!(
            HostedDiskLayout::from_command_line("console=ttyS0 rdinit=/init panic=-1").unwrap(),
            HostedDiskLayout::Legacy
        );
        assert_eq!(HostedDiskLayout::Legacy.parameter(), None);
        assert!(!HostedDiskLayout::Legacy.is_unified());

        let unified = HostedDiskLayout::unified(gen_a.clone()).unwrap();
        assert!(unified.is_unified());
        let param = unified.parameter().unwrap();
        assert_eq!(param, format!("codewire.disk_layout=unified:{gen_a}"));
        let cmdline = format!("console=ttyS0 codewire.hosted_broker=1 {param} panic=-1");
        assert_eq!(
            HostedDiskLayout::from_command_line(&cmdline).unwrap(),
            unified
        );

        // Duplicate, unknown, uppercase, short, or path-like values fail closed.
        for bad in [
            format!("{param} {param}"),
            "codewire.disk_layout=legacy".to_owned(),
            "codewire.disk_layout=unified:".to_owned(),
            format!("codewire.disk_layout=unified:{}", "A".repeat(64)),
            format!("codewire.disk_layout=unified:{}", "a".repeat(63)),
            format!("codewire.disk_layout=unified:../{}", "a".repeat(61)),
        ] {
            assert_eq!(
                HostedDiskLayout::from_command_line(&bad),
                Err(HostedControlError::InvalidContent),
                "expected refusal for {bad}"
            );
        }
    }

    fn sample_inline_binding(binding_token: &str) -> SignedInlineBinding {
        SignedInlineBinding {
            environment_id: "5f0c6a1e-0000-4000-8000-000000000010".to_owned(),
            pod_uid: "5f0c6a1e-0000-4000-8000-000000000020".to_owned(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.signature".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(binding_token),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "ab".repeat(64),
        }
    }

    #[test]
    fn signed_inline_binding_round_trips_and_enforces_token_fencing() {
        let challenge = [11_u8; HOSTED_CHALLENGE_LEN];
        let mut with_inline = tokens();
        with_inline.inline_binding = Some(Box::new(sample_inline_binding(&with_inline.binding)));

        // Debug redacts daemon_credential.
        let dbg = format!("{:?}", with_inline.inline_binding.as_ref().unwrap());
        assert!(!dbg.contains("cwtok.payload.signature"));
        assert!(dbg.contains("[REDACTED]"));

        // Wire compatibility: `inline_binding: None` omits the field entirely.
        let legacy_json = serde_json::to_string(&tokens()).unwrap();
        assert!(!legacy_json.contains("inline_binding"));

        let frame = HostedMessage::Tokens(with_inline.clone())
            .encode(&key(1), &challenge)
            .unwrap();
        let decoded = HostedMessage::decode(&frame, &key(1), &challenge).unwrap();
        assert_eq!(decoded, HostedMessage::Tokens(with_inline.clone()));

        // Token fencing: mismatched binding_token_sha256 is refused on encode.
        let mut wrong_token = with_inline.clone();
        wrong_token.binding = "synthetic-other-binding-token".to_owned();
        assert_eq!(
            HostedMessage::Tokens(wrong_token).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        // Zero migration epoch or excessive TTL is refused.
        let mut zero_epoch = with_inline.clone();
        zero_epoch.inline_binding.as_mut().unwrap().migration_epoch = 0;
        assert_eq!(
            HostedMessage::Tokens(zero_epoch).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
        let mut bad_ttl = with_inline;
        bad_ttl
            .inline_binding
            .as_mut()
            .unwrap()
            .expires_at_unix_secs = 1_700_000_000 + MAX_INLINE_BINDING_TTL_SECS + 1;
        assert_eq!(
            HostedMessage::Tokens(bad_ttl).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
    }

    #[test]
    fn signed_inline_binding_defaults_git_identity_and_interception_validation_and_redaction() {
        let challenge = [12_u8; HOSTED_CHALLENGE_LEN];
        let mut with_inline = tokens();
        let mut binding = sample_inline_binding(&with_inline.binding);
        binding.interception = true;
        binding.has_defaults = true;
        binding
            .defaults_environment
            .insert("APP_ENV".to_owned(), "dev-value-secret-check".to_owned());
        binding.git_email = Some("author@codewire.test".to_owned());
        binding.git_name = Some("Author Name".to_owned());
        with_inline.inline_binding = Some(Box::new(binding.clone()));

        // Debug redacts daemon_credential, git author personal data, and env values (#6006).
        let dbg = format!("{binding:?}");
        assert!(!dbg.contains("cwtok.payload.signature"));
        assert!(!dbg.contains("author@codewire.test"));
        assert!(!dbg.contains("Author Name"));
        assert!(!dbg.contains("dev-value-secret-check"));
        assert!(dbg.contains("has_defaults: true"));
        assert!(dbg.contains("has_git_identity: true"));

        // Wire round-trip preserves interception, defaults, and git identity.
        let frame = HostedMessage::Tokens(with_inline.clone())
            .encode(&key(1), &challenge)
            .unwrap();
        let decoded = HostedMessage::decode(&frame, &key(1), &challenge).unwrap();
        assert_eq!(decoded, HostedMessage::Tokens(with_inline));

        // Canonical signing bytes bind interception, defaults_environment, and git author.
        let base_bytes = binding.canonical_signing_bytes();
        let mut diff_interception = binding.clone();
        diff_interception.interception = false;
        assert_ne!(base_bytes, diff_interception.canonical_signing_bytes());
        let mut diff_env = binding.clone();
        diff_env
            .defaults_environment
            .insert("APP_ENV".to_owned(), "other".to_owned());
        assert_ne!(base_bytes, diff_env.canonical_signing_bytes());
        let mut diff_git = binding.clone();
        diff_git.git_email = Some("other@codewire.test".to_owned());
        assert_ne!(base_bytes, diff_git.canonical_signing_bytes());

        // Reject defaults populated when has_defaults is false.
        let mut unsigned_defaults = binding.clone();
        unsigned_defaults.has_defaults = false;
        assert_eq!(
            unsigned_defaults.validate(),
            Err(HostedControlError::InvalidContent)
        );

        // Reject CODEWIRE_HOME_ROOT in defaults_environment.
        let mut spoofed_home = binding.clone();
        spoofed_home
            .defaults_environment
            .insert("CODEWIRE_HOME_ROOT".to_owned(), "/tmp/spoof".to_owned());
        assert_eq!(
            spoofed_home.validate(),
            Err(HostedControlError::InvalidContent)
        );

        // Reject partial git identity (email without name).
        let mut partial_git = binding;
        partial_git.git_name = None;
        assert_eq!(
            partial_git.validate(),
            Err(HostedControlError::InvalidContent)
        );
    }

    #[test]
    fn reply_with_ack_decodes_both_v1_and_v2_and_rejects_tampering() {
        let challenge = [13_u8; HOSTED_CHALLENGE_LEN];
        // V1 fixed reply decodes with default TokensAck.
        let v1 = encode_reply(&key(1), &challenge, true);
        assert_eq!(
            reply_ack_payload_len(&v1[..HOSTED_REPLY_ACK_HEADER_LEN]).unwrap(),
            None
        );
        assert_eq!(
            decode_reply_with_ack(&v1, &key(1), &challenge).unwrap(),
            (true, TokensAck::default())
        );

        // V2 TokensAck reply round-trips and authenticates.
        let ack = TokensAck {
            inline_bound: true,
            host_public_key_openssh: Some(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest".to_owned(),
            ),
            egress_self_check_passed: true,
            daemon_bound: true,
            defaults_generation: Some(1),
            daemon_ready: true,
            async_access_supported: true,
            state_filesystem_resized: false,
        };
        let v2 = encode_reply_with_ack(&key(1), &challenge, true, &ack).unwrap();
        let payload_len = reply_ack_payload_len(&v2[..HOSTED_REPLY_ACK_HEADER_LEN])
            .unwrap()
            .expect("v2 payload length");
        assert_eq!(
            v2.len(),
            HOSTED_REPLY_ACK_HEADER_LEN + payload_len + TAG_LEN
        );
        assert_eq!(
            decode_reply_with_ack(&v2, &key(1), &challenge).unwrap(),
            (true, ack.clone())
        );

        // Tampered payload, wrong key, or wrong challenge fails closed.
        let mut tampered = v2.clone();
        tampered[HOSTED_REPLY_ACK_HEADER_LEN] ^= 1;
        assert_eq!(
            decode_reply_with_ack(&tampered, &key(1), &challenge),
            Err(HostedControlError::InvalidTag)
        );
        assert_eq!(
            decode_reply_with_ack(&v2, &key(2), &challenge),
            Err(HostedControlError::InvalidTag)
        );
        assert_eq!(
            decode_reply_with_ack(&v2, &key(1), &[14_u8; HOSTED_CHALLENGE_LEN]),
            Err(HostedControlError::InvalidTag)
        );
    }

    #[test]
    fn resume_and_bind_request_and_v3_reply_round_trip_and_reject_invalid_inputs() {
        let challenge = [15_u8; HOSTED_CHALLENGE_LEN];
        let entropy = [0x42_u8; crate::CHECKPOINT_HOST_ENTROPY_LEN];
        let req = HostedResumeAndBind {
            abi: crate::GUEST_CHECKPOINT_ABI,
            operation_id: Uuid::from_u128(11),
            vm_id: Uuid::from_u128(7),
            generation: 2,
            host_entropy_hex: HostedResumeAndBind::encode_host_entropy(&entropy),
            host_time_ns: 1_700_000_000_000_000_000,
            settings: Some(settings()),
            tokens: tokens(),
        };
        let frame = HostedMessage::ResumeAndBind(Box::new(req.clone()))
            .encode(&key(2), &challenge)
            .unwrap();
        assert_eq!(
            HostedMessage::peek_kind(&frame[..HOSTED_REQUEST_HEADER_LEN]).unwrap(),
            HOSTED_MESSAGE_KIND_RESUME_AND_BIND
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(2), &challenge).unwrap(),
            HostedMessage::ResumeAndBind(Box::new(req.clone()))
        );
        assert_eq!(req.decode_host_entropy().unwrap(), entropy);

        // Zero entropy is refused.
        let mut zero_entropy = req.clone();
        zero_entropy.host_entropy_hex =
            HostedResumeAndBind::encode_host_entropy(&[0_u8; crate::CHECKPOINT_HOST_ENTROPY_LEN]);
        assert_eq!(
            HostedMessage::ResumeAndBind(Box::new(zero_entropy)).encode(&key(2), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        // Zero host time is refused.
        let mut zero_time = req.clone();
        zero_time.host_time_ns = 0;
        assert_eq!(
            HostedMessage::ResumeAndBind(Box::new(zero_time)).encode(&key(2), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        // V3 reply round-trips and fails closed on tampering or wrong key.
        let reply = ResumeAndBindReply {
            reseeded: true,
            vmgenid_driver: true,
            removed_logins: false,
            clock_skew_ms: -42,
            tokens_ack: TokensAck {
                inline_bound: true,
                host_public_key_openssh: Some(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest".to_owned(),
                ),
                egress_self_check_passed: true,
                daemon_bound: true,
                defaults_generation: Some(2),
                daemon_ready: true,
                async_access_supported: true,
                state_filesystem_resized: false,
            },
        };
        let encoded = encode_resume_and_bind_reply(&key(2), &challenge, true, &reply).unwrap();
        assert_eq!(
            decode_resume_and_bind_reply(&encoded, &key(2), &challenge).unwrap(),
            (true, reply)
        );
        let mut tampered = encoded.clone();
        tampered[HOSTED_REPLY_ACK_HEADER_LEN] ^= 1;
        assert_eq!(
            decode_resume_and_bind_reply(&tampered, &key(2), &challenge),
            Err(HostedControlError::InvalidTag)
        );
        assert_eq!(
            decode_resume_and_bind_reply(&encoded, &key(1), &challenge),
            Err(HostedControlError::InvalidTag)
        );

        // Post-systemd golden snapshot handover (`settings: None`) also round-trips cleanly.
        let mut post_systemd = req;
        post_systemd.settings = None;
        let ps_frame = HostedMessage::ResumeAndBind(Box::new(post_systemd.clone()))
            .encode(&key(2), &challenge)
            .unwrap();
        assert_eq!(
            HostedMessage::decode(&ps_frame, &key(2), &challenge).unwrap(),
            HostedMessage::ResumeAndBind(Box::new(post_systemd))
        );
    }

    #[test]
    fn attach_and_detach_volumes_round_trip_with_mac_authentication() {
        let challenge = [0x42_u8; HOSTED_CHALLENGE_LEN];
        let attach = HostedMessage::AttachVolumes(crate::volumes::HostedVolumeAttach {
            mounts: vec![crate::volumes::HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
            }],
        });
        let frame = attach.encode(&key(1), &challenge).unwrap();
        assert_eq!(
            HostedMessage::peek_kind(&frame[..HOSTED_REQUEST_HEADER_LEN]).unwrap(),
            HOSTED_MESSAGE_KIND_ATTACH_VOLUMES
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(1), &challenge).unwrap(),
            attach
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(2), &challenge),
            Err(HostedControlError::InvalidTag)
        );

        let detach = HostedMessage::DetachVolumes(crate::volumes::HostedVolumeDetach {
            serials: vec!["CWVOL0".into()],
        });
        let detach_frame = detach.encode(&key(1), &challenge).unwrap();
        assert_eq!(
            HostedMessage::peek_kind(&detach_frame[..HOSTED_REQUEST_HEADER_LEN]).unwrap(),
            HOSTED_MESSAGE_KIND_DETACH_VOLUMES
        );
        assert_eq!(
            HostedMessage::decode(&detach_frame, &key(1), &challenge).unwrap(),
            detach
        );
    }

    #[test]
    fn trim_filesystems_round_trips_and_validates_budget() {
        let challenge = [0x55_u8; HOSTED_CHALLENGE_LEN];
        let trim = HostedMessage::TrimFilesystems(HostedTrimFilesystems { budget_ms: 500 });
        let frame = trim.encode(&key(1), &challenge).unwrap();
        assert_eq!(
            HostedMessage::peek_kind(&frame[..HOSTED_REQUEST_HEADER_LEN]).unwrap(),
            HOSTED_MESSAGE_KIND_TRIM_FILESYSTEMS
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(1), &challenge).unwrap(),
            trim
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(2), &challenge),
            Err(HostedControlError::InvalidTag)
        );
        assert_eq!(
            HostedMessage::TrimFilesystems(HostedTrimFilesystems { budget_ms: 0 })
                .encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
        assert_eq!(
            HostedMessage::TrimFilesystems(HostedTrimFilesystems {
                budget_ms: MAX_TRIM_FILESYSTEMS_BUDGET_MS + 1,
            })
            .encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
    }

    #[test]
    fn resize_state_filesystem_round_trips_and_validates_bounds() {
        let challenge = [0x66_u8; HOSTED_CHALLENGE_LEN];
        let target_bytes = 120 * 1024 * 1024 * 1024;
        let msg =
            HostedMessage::ResizeStateFilesystem(HostedResizeStateFilesystem { target_bytes });
        let frame = msg.encode(&key(1), &challenge).unwrap();
        assert_eq!(
            HostedMessage::peek_kind(&frame[..HOSTED_REQUEST_HEADER_LEN]).unwrap(),
            HOSTED_MESSAGE_KIND_RESIZE_STATE_FILESYSTEM
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(1), &challenge).unwrap(),
            msg
        );
        assert_eq!(
            HostedMessage::decode(&frame, &key(2), &challenge),
            Err(HostedControlError::InvalidTag)
        );
        assert_eq!(
            HostedMessage::ResizeStateFilesystem(HostedResizeStateFilesystem {
                target_bytes: MIN_RESIZE_STATE_FILESYSTEM_BYTES - 1,
            })
            .encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
        assert_eq!(
            HostedMessage::ResizeStateFilesystem(HostedResizeStateFilesystem {
                target_bytes: MAX_RESIZE_STATE_FILESYSTEM_BYTES + 1,
            })
            .encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );
    }

    #[test]
    fn inline_state_disk_resize_tokens_and_ack_preserve_wire_compatibility() {
        let challenge = [0x77_u8; HOSTED_CHALLENGE_LEN];

        // Legacy compatibility: `target_state_disk_bytes: None` is omitted on the wire.
        let plain_json = serde_json::to_string(&tokens()).unwrap();
        assert!(!plain_json.contains("target_state_disk_bytes"));

        // `target_state_disk_bytes: Some(...)` round-trips and validates bounds.
        let mut with_resize = tokens();
        with_resize.target_state_disk_bytes = Some(132 * 1024 * 1024 * 1024);
        let frame = HostedMessage::Tokens(with_resize.clone())
            .encode(&key(1), &challenge)
            .unwrap();
        assert_eq!(
            HostedMessage::decode(&frame, &key(1), &challenge).unwrap(),
            HostedMessage::Tokens(with_resize)
        );

        let mut too_small = tokens();
        too_small.target_state_disk_bytes = Some(MIN_RESIZE_STATE_FILESYSTEM_BYTES - 1);
        assert_eq!(
            HostedMessage::Tokens(too_small).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        let mut too_large = tokens();
        too_large.target_state_disk_bytes = Some(MAX_RESIZE_STATE_FILESYSTEM_BYTES + 1);
        assert_eq!(
            HostedMessage::Tokens(too_large).encode(&key(1), &challenge),
            Err(HostedControlError::InvalidContent)
        );

        // Legacy compatibility: `TokensAck::state_filesystem_resized == false` is omitted on wire.
        let ack_false = TokensAck::default();
        let ack_false_json = serde_json::to_string(&ack_false).unwrap();
        assert!(!ack_false_json.contains("state_filesystem_resized"));

        // Forward compatibility: `TokensAck` ignores unknown additive fields
        // from newer supervisors/guests across rolling upgrades.
        let future_ack: TokensAck = serde_json::from_str(
            r#"{"inline_bound":true,"future_capability_flag":true,"unknown_nested":{"a":1}}"#,
        )
        .unwrap();
        assert!(future_ack.inline_bound);
        assert!(!future_ack.state_filesystem_resized);

        // `state_filesystem_resized == true` round-trips in v2 reply.
        let ack_true = TokensAck {
            inline_bound: true,
            state_filesystem_resized: true,
            ..TokensAck::default()
        };
        let v2 = encode_reply_with_ack(&key(1), &challenge, true, &ack_true).unwrap();
        assert_eq!(
            decode_reply_with_ack(&v2, &key(1), &challenge).unwrap(),
            (true, ack_true)
        );

        // Capabilities default `inline_state_disk_resize` to false on older JSON payloads.
        let legacy_caps: HostedGuestCapabilities =
            serde_json::from_str(r#"{"inline_bind_async_access":true}"#).unwrap();
        assert!(legacy_caps.inline_bind_async_access);
        assert!(!legacy_caps.inline_state_disk_resize);
        let new_caps: HostedGuestCapabilities = serde_json::from_str(
            r#"{"inline_bind_async_access":true,"inline_state_disk_resize":true}"#,
        )
        .unwrap();
        assert!(new_caps.inline_state_disk_resize);
    }
}
