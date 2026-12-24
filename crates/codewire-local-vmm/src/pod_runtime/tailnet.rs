//! Host-terminated workspace tailnet hook for `standard` sandbox Pods.
//!
//! `pod-runtime` binds Pod `0.0.0.0:31000` exclusively (without `SO_REUSEADDR`
//! or `SO_REUSEPORT`) once at startup and holds the socket for the Pod's
//! entire lifetime. The host-side tailnet launcher (`codewire-cli`) clones the
//! socket on each coordinator/direct-UDP start and splices authenticated
//! tailnet TCP `:22` into the guest SSH ingress vsock port, waking a suspended
//! VM first. The guest VM never sees WireGuard/disco private keys and never
//! gets a raw UDP `:31000` bridge.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_INGRESS_CONNECT, HOSTED_SSH_INGRESS_VSOCK_PORT,
};
use codewire_vmm_guest_probe::vsock_auth::VsockRelayPreface;
use tokio::sync::{Notify, watch};

use super::HostedPaths;
use super::PodRuntimeError;
use super::suspend::{PausableVm, Suspender, WakeOutcome};

/// Asynchronous VM wake callback invoked before splicing an authenticated
/// tailnet SSH connection (`None`) or forwarding inbound bytes on an already
/// open stream (`Some(opened_epoch)`) into the guest. Returns the active
/// snapshot epoch on success so pre-snapshot streams never wake a later live
/// snapshot freeze.
pub type WakeVmFn = Arc<
    dyn Fn(Option<u64>) -> Pin<Box<dyn Future<Output = Result<u64, PodRuntimeError>> + Send>>
        + Send
        + Sync,
>;

/// Boxed future returned by [`HostTailnetLauncher::launch`].
pub type HostTailnetFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Runtime inputs handed to the host-terminated tailnet task for one running
/// VM generation inside `pod-runtime`.
pub struct HostTailnetContext {
    /// Exclusively bound Pod `0.0.0.0:31000` UDP socket held for the Pod's life.
    pub udp_socket: Arc<UdpSocket>,
    /// Running VM's hybrid vsock Unix socket path.
    pub vsock_socket: PathBuf,
    /// Mounted trust roots and projected token paths in the Pod container.
    pub hosted_paths: HostedPaths,
    /// Wakes a suspended VM before connecting to guest SSH over vsock.
    pub wake_vm: WakeVmFn,
    /// Notified on guest `bound`/`rebind-ok` or Pod published-port (`7777`/`2222`)
    /// ingress so the host tailnet queries `BindWorkspace` only once bound.
    pub bound_notify: Arc<Notify>,
    /// Per-boot capability preface required on host-facing `vsock:7785`
    /// (`<vsock_socket>_7785`) so direct unprivileged guest dials bypassing
    /// `/codewire/run/cw-api.sock` are rejected (#8584).
    pub api_proxy_preface: VsockRelayPreface,
    /// Signals `true` when the VM exits, hibernates, or falls back from restore.
    pub shutdown: watch::Receiver<bool>,
}

/// Launches the host-terminated workspace tailnet peer for a `standard` Pod.
///
/// Injected by `codewire-cli` when invoking `cw __pod-runtime` so
/// `codewire-local-vmm` stays decoupled from the tailnet/coordinator crates.
pub trait HostTailnetLauncher: Send + Sync + 'static {
    fn launch(&self, context: HostTailnetContext) -> HostTailnetFuture;
}

/// Pair of launcher + Pod-lifetime exclusive UDP socket passed through
/// `pod_runtime`'s boot/restore helpers.
pub(super) struct HostTailnetRuntime<'a> {
    pub launcher: &'a Arc<dyn HostTailnetLauncher>,
    pub udp_socket: &'a Arc<UdpSocket>,
}

/// Owns a spawned host-terminated tailnet task and shuts it down cleanly on
/// drop or explicit [`Self::stop`].
pub(super) struct HostTailnetGuard {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl HostTailnetGuard {
    pub(super) fn spawn<V: PausableVm + 'static>(
        runtime: &HostTailnetRuntime<'_>,
        vsock_socket: &Path,
        hosted_paths: &HostedPaths,
        suspender: Arc<Suspender<V>>,
        bound_notify: Arc<Notify>,
        api_proxy_preface: VsockRelayPreface,
    ) -> Self {
        let (shutdown, shutdown_rx) = watch::channel(false);
        let wake_vm: WakeVmFn = Arc::new(move |opened_epoch| {
            let suspender = Arc::clone(&suspender);
            Box::pin(async move {
                let outcome = match opened_epoch {
                    None => suspender.wake_inbound().await?,
                    Some(epoch) => suspender.wake_existing_stream(epoch).await?,
                };
                match outcome {
                    WakeOutcome::AlreadyRunning { snapshot_epoch }
                    | WakeOutcome::Woke { snapshot_epoch } => Ok(snapshot_epoch),
                    WakeOutcome::DeferredForSnapshotFreeze => Err(PodRuntimeError::GuestFailed(
                        "live snapshot freeze active".to_owned(),
                    )),
                }
            })
        });
        let context = HostTailnetContext {
            udp_socket: Arc::clone(runtime.udp_socket),
            vsock_socket: vsock_socket.to_owned(),
            hosted_paths: hosted_paths.clone(),
            wake_vm,
            bound_notify,
            api_proxy_preface,
            shutdown: shutdown_rx,
        };
        let task = tokio::spawn(runtime.launcher.launch(context));
        Self { shutdown, task }
    }

    /// Signals shutdown and aborts the host tailnet task.
    pub(super) fn stop(self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

impl Drop for HostTailnetGuard {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

/// Binds Pod `0.0.0.0:31000` exclusively without `SO_REUSEADDR` or
/// `SO_REUSEPORT` so no second socket in the Pod network namespace can claim
/// or shadow the tailnet UDP port.
pub fn bind_exclusive_tailnet_udp() -> io::Result<Arc<UdpSocket>> {
    bind_exclusive_udp_at(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT,
    ))
}

/// Binds `addr` exclusively without `SO_REUSEADDR` or `SO_REUSEPORT`, sets it
/// nonblocking, and verifies both socket options are zero.
pub fn bind_exclusive_udp_at(addr: SocketAddrV4) -> io::Result<Arc<UdpSocket>> {
    let socket = UdpSocket::bind(SocketAddr::V4(addr))?;
    socket.set_nonblocking(true)?;
    ensure_socket_option_zero(&socket, libc::SO_REUSEADDR, "SO_REUSEADDR")?;
    ensure_socket_option_zero(&socket, libc::SO_REUSEPORT, "SO_REUSEPORT")?;
    Ok(Arc::new(socket))
}

fn ensure_socket_option_zero(
    socket: &UdpSocket,
    option: libc::c_int,
    name: &'static str,
) -> io::Result<()> {
    let mut value: libc::c_int = 1;
    let mut len = u32::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::other("socklen_t overflow"))?;
    // SAFETY: `socket` is a live UDP descriptor and `value`/`len` point to
    // initialized stack storage sized for `c_int`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if value != 0 {
        return Err(io::Error::other(format!(
            "exclusive tailnet UDP socket unexpectedly has {name}={value}"
        )));
    }
    Ok(())
}

/// Wakes a suspended VM if needed and dials the guest's SSH ingress hybrid
/// vsock port (`7782` -> guest `127.0.0.1:2222`), returning the connected stream
/// together with the snapshot epoch observed when the connection was admitted.
pub async fn connect_guest_ssh(
    vsock_socket: &Path,
    wake_vm: &WakeVmFn,
) -> io::Result<(tokio::net::UnixStream, u64)> {
    let opened_epoch = (wake_vm)(None)
        .await
        .map_err(|error| io::Error::other(format!("wake VM for tailnet SSH: {error}")))?;
    let stream = tokio::time::timeout(
        HOSTED_INGRESS_CONNECT,
        crate::hybrid_vsock::connect_hybrid_vsock(vsock_socket, HOSTED_SSH_INGRESS_VSOCK_PORT),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out connecting guest SSH vsock",
        )
    })?
    .map_err(|error| io::Error::other(format!("connect guest SSH vsock: {error}")))?;
    Ok((stream, opened_epoch))
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd as _;

    use super::*;

    fn try_raw_udp_bind(
        ip: Ipv4Addr,
        port: u16,
        reuse_addr: bool,
        reuse_port: bool,
    ) -> io::Result<()> {
        // SAFETY: `socket` creates a fresh AF_INET/SOCK_DGRAM descriptor.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Own the fd so it is always closed on every return path.
        // SAFETY: `fd` was just returned by `libc::socket` and is owned solely here.
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let set_opt = |opt: libc::c_int, enabled: bool| -> io::Result<()> {
            if !enabled {
                return Ok(());
            }
            let one: libc::c_int = 1;
            let len = u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap();
            // SAFETY: `owned` is a live UDP socket and `one` is initialized stack memory.
            let rc = unsafe {
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&one as *const libc::c_int).cast::<libc::c_void>(),
                    len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        set_opt(libc::SO_REUSEADDR, reuse_addr)?;
        set_opt(libc::SO_REUSEPORT, reuse_port)?;
        let addr = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap(),
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        let len = u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap();
        // SAFETY: `owned` is live and `addr` is a properly initialized `sockaddr_in`.
        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[test]
    fn exclusive_udp_bind_refuses_all_reuse_combinations_with_eaddrinuse() {
        let held = bind_exclusive_udp_at(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        assert_ne!(port, 0);

        for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST] {
            for (reuse_addr, reuse_port) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let err = try_raw_udp_bind(ip, port, reuse_addr, reuse_port).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::AddrInUse,
                    "expected EADDRINUSE for {ip}:{port} (SO_REUSEADDR={reuse_addr}, SO_REUSEPORT={reuse_port}), got {err:?}"
                );
            }
        }

        // Cloning and dropping a clone (as reconnects do) never releases the
        // exclusive bind held by `held`.
        let cloned = held.try_clone().unwrap();
        drop(cloned);
        let err = try_raw_udp_bind(Ipv4Addr::UNSPECIFIED, port, true, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }
}
