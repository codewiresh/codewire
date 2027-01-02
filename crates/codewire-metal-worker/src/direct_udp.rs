//! Per-VM direct-UDP port pool and host-terminated workspace tailnet for
//! `cw-metal-worker` (#8109).
//!
//! Mirrors the `standard` Pod host-terminated tailnet boundary (#6836):
//! - Each non-confidential VM receives a unique port from the worker's
//!   configured direct-UDP range, bound exclusively without `SO_REUSEADDR` or
//!   `SO_REUSEPORT`.
//! - WireGuard and disco private keys stay strictly in host RAM; unauthenticated
//!   UDP datagrams are silently dropped by `codewire-tailnet`.
//! - Authenticated tailnet TCP `:22` connections splice into the VM's SSH
//!   ingress hybrid vsock port (`7782` -> guest `127.0.0.1:2222`).
//! - Cloud Hypervisor's per-VM empty netns, `--seccomp true`, and `--landlock`
//!   posture remain completely untouched.
//! - Confidential AMD SEV-SNP VMs never receive a direct-UDP lease or
//!   host-terminated tailnet; their WireGuard peer stays strictly inside
//!   encrypted guest RAM.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::WorkerError;

/// Worker env var advertising the public/routable direct-UDP IPv4/IPv6 address
/// (e.g. the transport zone's direct-UDP VIP or node public IP). Unset or empty
/// keeps direct UDP strictly disabled (fail-closed).
pub const CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV: &str = "CW_METAL_DIRECT_UDP_ADVERTISE_IP";
/// Optional local IPv4 bind address for per-VM direct-UDP sockets (defaults to
/// `0.0.0.0` when `CW_METAL_DIRECT_UDP_ADVERTISE_IP` is set).
pub const CW_METAL_DIRECT_UDP_BIND_IP_ENV: &str = "CW_METAL_DIRECT_UDP_BIND_IP";
/// Inclusive start of the per-VM direct-UDP port range (defaults to `32000`).
pub const CW_METAL_DIRECT_UDP_PORT_START_ENV: &str = "CW_METAL_DIRECT_UDP_PORT_START";
/// Inclusive end of the per-VM direct-UDP port range (defaults to `60999`).
pub const CW_METAL_DIRECT_UDP_PORT_END_ENV: &str = "CW_METAL_DIRECT_UDP_PORT_END";
/// Worker env var naming the node's runtime transport zone (e.g. `example-zone`).
pub const CW_METAL_TRANSPORT_ZONE_ENV: &str = "CW_METAL_TRANSPORT_ZONE";

pub const DEFAULT_DIRECT_UDP_PORT_START: u16 = 32_000;
pub const DEFAULT_DIRECT_UDP_PORT_END: u16 = 60_999;
/// Short reuse cooldown applied when a direct-UDP port is released so a newly
/// spawned VM cannot race into `EADDRINUSE` while the prior supervisor socket
/// finishes closing.
pub const DEFAULT_DIRECT_UDP_REUSE_COOLDOWN: Duration = Duration::from_secs(5);
/// Prometheus counter incremented when direct-UDP port exhaustion degrades a
/// VM to DERP/UDP-relay instead of failing VM creation.
pub const DIRECT_UDP_RELAY_FALLBACK_METRIC: &str = "metal_worker_direct_udp_relay_fallback_total";

/// Validated direct-UDP listener configuration for one `cw-metal-worker` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectUdpConfig {
    pub advertise_ip: IpAddr,
    pub bind_ip: Ipv4Addr,
    pub port_start: u16,
    pub port_end: u16,
}

impl DirectUdpConfig {
    /// Parses direct-UDP settings from environment variables.
    ///
    /// Returns `Ok(None)` when `CW_METAL_DIRECT_UDP_ADVERTISE_IP` is unset or
    /// blank so workers stay fail-closed unless explicitly configured.
    pub fn from_env_lookup<F>(get: F) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_ip = match get(CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV) {
            Some(v) if !v.trim().is_empty() => v,
            _ => return Ok(None),
        };
        let advertise_ip: IpAddr = raw_ip
            .trim()
            .parse()
            .with_context(|| format!("parse {CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV}={raw_ip:?}"))?;
        let bind_ip = match get(CW_METAL_DIRECT_UDP_BIND_IP_ENV) {
            Some(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<Ipv4Addr>()
                .with_context(|| format!("parse {CW_METAL_DIRECT_UDP_BIND_IP_ENV}={raw:?}"))?,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let port_start = match get(CW_METAL_DIRECT_UDP_PORT_START_ENV) {
            Some(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .with_context(|| format!("parse {CW_METAL_DIRECT_UDP_PORT_START_ENV}={raw:?}"))?,
            _ => DEFAULT_DIRECT_UDP_PORT_START,
        };
        let port_end = match get(CW_METAL_DIRECT_UDP_PORT_END_ENV) {
            Some(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .with_context(|| format!("parse {CW_METAL_DIRECT_UDP_PORT_END_ENV}={raw:?}"))?,
            _ => DEFAULT_DIRECT_UDP_PORT_END,
        };
        let cfg = Self {
            advertise_ip,
            bind_ip,
            port_start,
            port_end,
        };
        cfg.validate()?;
        Ok(Some(cfg))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.advertise_ip.is_unspecified() || self.advertise_ip.is_multicast() {
            bail!(
                "{CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV} must be a routable unicast address, got {}",
                self.advertise_ip
            );
        }
        if let IpAddr::V4(v4) = self.advertise_ip
            && v4.is_broadcast()
        {
            bail!("{CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV} must not be broadcast, got {v4}");
        }
        if self.port_start < 1024 {
            bail!(
                "{CW_METAL_DIRECT_UDP_PORT_START_ENV} must be >= 1024, got {}",
                self.port_start
            );
        }
        if self.port_end < self.port_start {
            bail!(
                "{CW_METAL_DIRECT_UDP_PORT_END_ENV} ({}) must be >= {CW_METAL_DIRECT_UDP_PORT_START_ENV} ({})",
                self.port_end,
                self.port_start
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
struct PoolState {
    in_use: HashSet<u16>,
    cooling: HashMap<u16, Instant>,
    cursor: u16,
}

/// Thread-safe per-node pool of exclusively bound direct-UDP sockets.
#[derive(Debug)]
pub struct DirectUdpPortPool {
    config: DirectUdpConfig,
    reuse_cooldown: Duration,
    relay_fallback_total: AtomicU64,
    state: Mutex<PoolState>,
}

impl DirectUdpPortPool {
    pub fn new(config: DirectUdpConfig) -> anyhow::Result<Arc<Self>> {
        Self::new_with_cooldown(config, DEFAULT_DIRECT_UDP_REUSE_COOLDOWN)
    }

    pub fn new_with_cooldown(
        config: DirectUdpConfig,
        reuse_cooldown: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let cursor = config.port_start;
        Ok(Arc::new(Self {
            config,
            reuse_cooldown,
            relay_fallback_total: AtomicU64::new(0),
            state: Mutex::new(PoolState {
                in_use: HashSet::new(),
                cooling: HashMap::new(),
                cursor,
            }),
        }))
    }

    pub fn config(&self) -> &DirectUdpConfig {
        &self.config
    }

    pub fn active_leases(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_use
            .len()
    }

    /// Record that a VM degraded to DERP/UDP-relay because the direct-UDP port
    /// pool had no available port, returning the updated counter value.
    pub fn record_relay_fallback(&self) -> u64 {
        self.relay_fallback_total.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Total number of VMs degraded to DERP/UDP-relay due to direct-UDP pool
    /// exhaustion on this worker.
    pub fn relay_fallback_total(&self) -> u64 {
        self.relay_fallback_total.load(Ordering::Acquire)
    }

    /// Render direct-UDP pool metrics in Prometheus text exposition format.
    pub fn render_metrics(&self) -> String {
        let fallbacks = self.relay_fallback_total();
        format!(
            "# HELP {DIRECT_UDP_RELAY_FALLBACK_METRIC} Total VMs degraded to DERP/UDP-relay due to direct-UDP port pool exhaustion.\n\
             # TYPE {DIRECT_UDP_RELAY_FALLBACK_METRIC} counter\n\
             {DIRECT_UDP_RELAY_FALLBACK_METRIC} {fallbacks}\n"
        )
    }

    fn claim_next_port(&self) -> Option<u16> {
        let span = usize::from(self.config.port_end - self.config.port_start) + 1;
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.cooling.retain(|_, ready_at| *ready_at > now);
        for _ in 0..span {
            let port = state.cursor;
            state.cursor = if port == self.config.port_end {
                self.config.port_start
            } else {
                port + 1
            };
            if !state.cooling.contains_key(&port) && state.in_use.insert(port) {
                return Some(port);
            }
        }
        None
    }

    /// Reserves an unused port from `[port_start..=port_end]` and binds an
    /// exclusive non-blocking UDP socket without `SO_REUSEADDR`/`SO_REUSEPORT`.
    pub fn allocate(self: &Arc<Self>) -> Result<DirectUdpLease, WorkerError> {
        let span = usize::from(self.config.port_end - self.config.port_start) + 1;
        for _ in 0..span {
            let Some(port) = self.claim_next_port() else {
                return Err(WorkerError::CapacityExhausted(format!(
                    "direct-UDP port pool exhausted ({}..={})",
                    self.config.port_start, self.config.port_end
                )));
            };
            let bind_addr = SocketAddrV4::new(self.config.bind_ip, port);
            match bind_exclusive_udp_at(bind_addr) {
                Ok(socket) => {
                    let advertise_endpoint =
                        SocketAddr::new(self.config.advertise_ip, port).to_string();
                    return Ok(DirectUdpLease {
                        pool: Arc::clone(self),
                        port,
                        bind_addr,
                        advertise_endpoint,
                        socket: Some(socket),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.in_use.remove(&port);
                    continue;
                }
                Err(err) => {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.in_use.remove(&port);
                    return Err(WorkerError::Vmm(format!(
                        "bind exclusive direct-UDP socket on {bind_addr}: {err}"
                    )));
                }
            }
        }
        Err(WorkerError::CapacityExhausted(format!(
            "no bindable direct-UDP port available in {}..={}",
            self.config.port_start, self.config.port_end
        )))
    }

    /// Reserves an unused port from `[port_start..=port_end]` without binding
    /// a socket in `cw-metal-worker`, so `__metal-hosted-supervisor` inside
    /// `cw-metal-holder` can bind the exclusive UDP socket in its own process
    /// and survive worker restarts with zero dropped packets (#8109).
    pub fn allocate_port_only(self: &Arc<Self>) -> Result<DirectUdpLease, WorkerError> {
        let Some(port) = self.claim_next_port() else {
            return Err(WorkerError::CapacityExhausted(format!(
                "direct-UDP port pool exhausted ({}..={})",
                self.config.port_start, self.config.port_end
            )));
        };
        let bind_addr = SocketAddrV4::new(self.config.bind_ip, port);
        let advertise_endpoint = SocketAddr::new(self.config.advertise_ip, port).to_string();
        Ok(DirectUdpLease {
            pool: Arc::clone(self),
            port,
            bind_addr,
            advertise_endpoint,
            socket: None,
        })
    }

    /// Re-reserves a specific `port` already bound by an adopted live VM inside
    /// `cw-metal-holder` so newly created VMs cannot collide with it (#8109).
    pub fn reserve_adopted(self: &Arc<Self>, port: u16) -> Result<DirectUdpLease, WorkerError> {
        if port < self.config.port_start || port > self.config.port_end {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted direct-UDP port {port} outside configured range {}..={}",
                self.config.port_start, self.config.port_end
            )));
        }
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if !state.in_use.insert(port) {
                return Err(WorkerError::InvalidRequest(format!(
                    "adopted direct-UDP port {port} is already reserved"
                )));
            }
            state.cooling.remove(&port);
        }
        let bind_addr = SocketAddrV4::new(self.config.bind_ip, port);
        let advertise_endpoint = SocketAddr::new(self.config.advertise_ip, port).to_string();
        Ok(DirectUdpLease {
            pool: Arc::clone(self),
            port,
            bind_addr,
            advertise_endpoint,
            socket: None,
        })
    }

    fn release(&self, port: u16) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.in_use.remove(&port)
            && !self.reuse_cooldown.is_zero()
            && let Some(ready_at) = Instant::now().checked_add(self.reuse_cooldown)
        {
            state.cooling.insert(port, ready_at);
        }
    }
}

/// RAII lease for one VM's exclusively bound direct-UDP socket.
#[derive(Debug)]
pub struct DirectUdpLease {
    pool: Arc<DirectUdpPortPool>,
    port: u16,
    bind_addr: SocketAddrV4,
    advertise_endpoint: String,
    socket: Option<Arc<UdpSocket>>,
}

impl DirectUdpLease {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn bind_addr(&self) -> SocketAddrV4 {
        self.bind_addr
    }

    pub fn advertise_endpoint(&self) -> &str {
        &self.advertise_endpoint
    }

    pub fn socket(&self) -> Option<Arc<UdpSocket>> {
        self.socket.as_ref().map(Arc::clone)
    }
}

impl Drop for DirectUdpLease {
    fn drop(&mut self) {
        // Close the bound socket before returning the port to the pool so a
        // concurrent caller cannot claim the port while this fd is still open.
        self.socket.take();
        self.pool.release(self.port);
    }
}

/// Owns a VM's direct-UDP socket lease and optional host-terminated tailnet
/// task, ensuring both shut down and release the port deterministically.
pub struct MetalDirectUdpHandle {
    lease: DirectUdpLease,
    shutdown: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

impl MetalDirectUdpHandle {
    /// Wraps a bare socket lease (without a background tailnet task, used in
    /// unit tests or builds without `hosted-guest`).
    pub fn from_lease(lease: DirectUdpLease) -> Self {
        Self {
            lease,
            shutdown: None,
            task: None,
        }
    }

    pub fn advertise_endpoint(&self) -> &str {
        self.lease.advertise_endpoint()
    }

    pub fn port(&self) -> u16 {
        self.lease.port()
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            tx.send_replace(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for MetalDirectUdpHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            tx.send_replace(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Binds `addr` exclusively without `SO_REUSEADDR` or `SO_REUSEPORT`, sets it
/// nonblocking, and verifies both socket options are zero on Linux.
pub fn bind_exclusive_udp_at(addr: SocketAddrV4) -> io::Result<Arc<UdpSocket>> {
    let socket = UdpSocket::bind(SocketAddr::V4(addr))?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    {
        ensure_socket_option_zero(&socket, libc::SO_REUSEADDR, "SO_REUSEADDR")?;
        ensure_socket_option_zero(&socket, libc::SO_REUSEPORT, "SO_REUSEPORT")?;
    }
    Ok(Arc::new(socket))
}

#[cfg(target_os = "linux")]
fn ensure_socket_option_zero(
    socket: &UdpSocket,
    option: libc::c_int,
    name: &'static str,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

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
            "exclusive direct-UDP socket unexpectedly has {name}={value}"
        )));
    }
    Ok(())
}

pub use codewire_metal_types::direct_udp::parse_direct_udp_endpoint;

#[cfg(feature = "hosted-guest")]
mod host_tailnet {
    use std::collections::BTreeSet;
    use std::io;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use anyhow::{Context as _, anyhow};
    use async_trait::async_trait;
    use codewire_daemon::access::{
        AccessFields, IdentityFileFields, MeshFields, TailscaleFields, WorkspaceAccessGrant,
    };
    use codewire_daemon::app_ports::AppPorts;
    use codewire_proto::codewire::internal::v1::{
        AllocatePeerRelayRequest, BindWorkspaceRequest, RecordHostKeyRequest, RefreshAccessRequest,
        WorkspaceAccess, WorkspaceBindingServiceClient,
    };
    use codewire_tailnet::netstack::TcpStream as TailnetStream;
    use codewire_tls::ConnectOriginTransport;
    use codewire_vmm_guest_probe::hosted_control::{
        HOSTED_INGRESS_CONNECT, HOSTED_INGRESS_IDLE, HOSTED_INGRESS_MAX_JOINS,
        HOSTED_SSH_INGRESS_VSOCK_PORT, join_until_idle_waking,
    };
    use codewire_workspace_access::daemon_access::{
        AccessControlPlane, ControlPlaneError, PeerRelayAllocation,
    };
    use codewire_workspace_access::daemon_tailnet::{
        self, AccessGrants, DaemonTailnetConfig, PublicCoordinator, TailnetSshServer,
    };
    use codewire_workspace_access::platform::DaemonPlatform;
    use connectrpc::client::{CallOptions, ClientConfig};
    use connectrpc::{ConnectError, ErrorCode};
    use http::HeaderValue;
    use http::header::AUTHORIZATION;
    use serde::{Deserialize, Serialize};
    use tokio::sync::{Semaphore, watch};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{DirectUdpLease, MetalDirectUdpHandle};

    const BIND_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
    const BIND_MAX_BACKOFF: Duration = Duration::from_secs(2);
    const BIND_RPC_TIMEOUT: Duration = Duration::from_secs(10);

    struct AbortOnDrop(tokio::task::JoinHandle<()>);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// Serializable broker endpoint snapshot passed over stdin JSON into
    /// `__metal-hosted-supervisor` so the per-VM WireGuard peer runs inside
    /// `cw-metal-holder` and survives `cw-metal-worker` restarts (#8109).
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SupervisorBrokerConfig {
        pub binding: SocketAddr,
        pub coordinator: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mesh: Option<SocketAddr>,
        pub derp_host: String,
        pub derp_addr: SocketAddr,
    }

    /// Serializable tailnet configuration passed over stdin JSON into
    /// `__metal-hosted-supervisor` (#8109).
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SupervisorTailnetConfig {
        pub binding_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub binding_addr: Option<SocketAddr>,
        pub binding_tls_roots_dir: PathBuf,
        pub coordinator_extra_roots_dir: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub broker: Option<SupervisorBrokerConfig>,
    }

    /// Per-VM Direct-UDP WireGuard peer specification executed inside
    /// `__metal-hosted-supervisor` (in `cw-metal-holder`'s Pod netns).
    /// Passed strictly over stdin JSON (never argv/env) and never set for
    /// confidential AMD SEV-SNP VMs.
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SupervisorDirectUdpSpec {
        pub vm_id: String,
        pub pod_uid: String,
        pub bind_addr: std::net::SocketAddrV4,
        pub vsock_root_dir: PathBuf,
        pub expected_vsock_uid: u32,
        pub daemon_token: String,
        pub tailnet: SupervisorTailnetConfig,
    }

    impl std::fmt::Debug for SupervisorDirectUdpSpec {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SupervisorDirectUdpSpec")
                .field("vm_id", &self.vm_id)
                .field("pod_uid", &self.pod_uid)
                .field("bind_addr", &self.bind_addr)
                .field("vsock_root_dir", &self.vsock_root_dir)
                .field("expected_vsock_uid", &self.expected_vsock_uid)
                .field("daemon_token", &"[REDACTED]")
                .field("tailnet", &self.tailnet)
                .finish()
        }
    }

    /// Handle for a Direct-UDP WireGuard peer running inside
    /// `__metal-hosted-supervisor`.
    pub struct SupervisorDirectUdpHandle {
        bind_addr: std::net::SocketAddrV4,
        shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl SupervisorDirectUdpHandle {
        pub fn bind_addr(&self) -> std::net::SocketAddrV4 {
            self.bind_addr
        }

        pub fn shutdown(self) {
            self.shutdown.send_replace(true);
            self.task.abort();
        }
    }

    impl Drop for SupervisorDirectUdpHandle {
        fn drop(&mut self) {
            self.shutdown.send_replace(true);
            self.task.abort();
        }
    }

    /// Worker-wide configuration for spawning per-VM host-terminated tailnet
    /// peers on `cw-metal-worker`.
    #[derive(Clone)]
    pub struct MetalTailnetConfig {
        pub binding_url: String,
        pub binding_addr: Option<SocketAddr>,
        pub binding_tls_roots_dir: PathBuf,
        pub coordinator_extra_roots_dir: PathBuf,
        pub broker: Option<codewire_daemon::BrokerPlatform>,
    }

    impl MetalTailnetConfig {
        /// Convert into a serializable [`SupervisorTailnetConfig`] for
        /// hosting the per-VM WireGuard peer inside `__metal-hosted-supervisor`.
        pub fn to_supervisor_config(&self) -> SupervisorTailnetConfig {
            SupervisorTailnetConfig {
                binding_url: self.binding_url.clone(),
                binding_addr: self.binding_addr,
                binding_tls_roots_dir: self.binding_tls_roots_dir.clone(),
                coordinator_extra_roots_dir: self.coordinator_extra_roots_dir.clone(),
                broker: self.broker.as_ref().map(|b| SupervisorBrokerConfig {
                    binding: SocketAddr::from(b.binding()),
                    coordinator: SocketAddr::from(b.coordinator()),
                    mesh: b.mesh().map(SocketAddr::from),
                    derp_host: b.derp().host().to_owned(),
                    derp_addr: SocketAddr::from(b.derp().address()),
                }),
            }
        }
        pub fn from_env() -> anyhow::Result<Option<Self>> {
            Self::from_env_lookup(|key| std::env::var(key).ok())
        }

        pub fn from_env_lookup<F>(get: F) -> anyhow::Result<Option<Self>>
        where
            F: Fn(&str) -> Option<String>,
        {
            let binding_url = match get("CODEWIRE_WORKSPACE_BINDING_URL") {
                Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
                _ => return Ok(None),
            };
            let binding_addr = get("CODEWIRE_WORKSPACE_BINDING_ADDR")
                .and_then(|raw| raw.trim().parse::<SocketAddr>().ok());
            let binding_tls_roots_dir = get("CW_METAL_BINDING_TLS_ROOTS_DIR")
                .filter(|v| !v.trim().is_empty())
                .map(|v| PathBuf::from(v.trim()))
                .unwrap_or_else(|| PathBuf::from("/etc/codewire/binding-roots"));
            let coordinator_extra_roots_dir = get("CW_METAL_COORDINATOR_EXTRA_ROOTS_DIR")
                .filter(|v| !v.trim().is_empty())
                .map(|v| PathBuf::from(v.trim()))
                .unwrap_or_else(|| {
                    PathBuf::from(codewire_daemon_proto::COORDINATOR_EXTRA_ROOTS_MOUNT_PATH)
                });
            let broker = codewire_daemon::BrokerPlatform::from_lookup(&|k| {
                get(k).map(std::ffi::OsString::from)
            })
            .context("parse broker platform addresses for metal host tailnet")?;
            Ok(Some(Self {
                binding_url,
                binding_addr,
                binding_tls_roots_dir,
                coordinator_extra_roots_dir,
                broker,
            }))
        }
    }

    fn direct_ipv4_dial() -> codewire_tls::PeerDial {
        Arc::new(|peer| {
            Box::pin(async move {
                match peer {
                    SocketAddr::V4(peer) => tokio::net::TcpStream::connect(peer).await,
                    SocketAddr::V6(_) => Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "metal host tailnet platform connections use IPv4 only",
                    )),
                }
            })
        })
    }

    struct MetalBindingPlane {
        client: WorkspaceBindingServiceClient<ConnectOriginTransport>,
        daemon_token: Zeroizing<String>,
        in_flight: tokio::sync::Mutex<()>,
    }

    impl MetalBindingPlane {
        fn new_from_parts(
            binding_url: &str,
            binding_tls_roots_dir: &std::path::Path,
            route_addr: Option<SocketAddr>,
            daemon_token: Zeroizing<String>,
        ) -> anyhow::Result<Self> {
            let roots_file = binding_tls_roots_dir.join("ca.crt");
            let origin = binding_url.trim_end_matches('/');
            let mut transport = ConnectOriginTransport::for_origin(origin, &roots_file)
                .with_context(|| {
                    format!(
                        "build workspace binding transport with roots {}",
                        roots_file.display()
                    )
                })?
                .http1_only();
            if let Some(peer) = route_addr {
                transport = transport.dialing_through(peer, direct_ipv4_dial());
            }
            let client_cfg =
                ClientConfig::new(origin.parse()?).with_default_timeout(BIND_RPC_TIMEOUT);
            Ok(Self {
                client: WorkspaceBindingServiceClient::new(transport, client_cfg),
                daemon_token,
                in_flight: tokio::sync::Mutex::new(()),
            })
        }

        fn new(cfg: &MetalTailnetConfig, daemon_token: Zeroizing<String>) -> anyhow::Result<Self> {
            let route_addr = cfg
                .broker
                .as_ref()
                .map(|b| SocketAddr::from(b.binding()))
                .or(cfg.binding_addr);
            Self::new_from_parts(
                &cfg.binding_url,
                &cfg.binding_tls_roots_dir,
                route_addr,
                daemon_token,
            )
        }

        fn call_options(&self) -> Result<CallOptions, ControlPlaneError> {
            let token = self.daemon_token.trim();
            if token.is_empty() {
                return Err(ControlPlaneError::Retryable);
            }
            let authorization = Zeroizing::new(format!("Bearer {token}"));
            let mut header = HeaderValue::try_from(authorization.as_str())
                .map_err(|_| ControlPlaneError::Retryable)?;
            header.set_sensitive(true);
            CallOptions::default()
                .try_with_header(AUTHORIZATION, header)
                .map_err(|_| ControlPlaneError::Retryable)
        }

        async fn fetch_bound_access(
            &self,
            expected_pod_uid: &str,
        ) -> Result<Option<(Uuid, WorkspaceAccessGrant)>, ControlPlaneError> {
            let _guard = self.in_flight.lock().await;
            let options = self.call_options()?;
            let mut response = match self
                .client
                .bind_workspace_with_options(
                    BindWorkspaceRequest {
                        wait_seconds: 0,
                        ..Default::default()
                    },
                    options,
                )
                .await
            {
                Ok(resp) => resp.into_owned(),
                Err(err) if err.code == ErrorCode::NotFound => return Ok(None),
                Err(err) => return Err(classify_control_plane_error(&err)),
            };
            // Never retain the guest daemon credential in host tailnet memory.
            drop(Zeroizing::new(std::mem::take(
                &mut response.daemon_credential,
            )));
            let access = match response.access.as_option() {
                None => return Ok(None),
                Some(access) => validate_access(access)?,
            };
            if let Some(access) = response.access.as_option_mut() {
                drop(Zeroizing::new(std::mem::take(&mut access.peer_token)));
            }
            let expected_uid =
                Uuid::parse_str(expected_pod_uid.trim()).map_err(|_| ControlPlaneError::Refused)?;
            let returned_uid = Uuid::parse_str(response.pod_uid.trim())
                .map_err(|_| ControlPlaneError::Retryable)?;
            if returned_uid != expected_uid {
                return Err(ControlPlaneError::Retryable);
            }
            let environment_id = Uuid::parse_str(response.environment_id.trim())
                .map_err(|_| ControlPlaneError::Retryable)?;
            Ok(Some((environment_id, access)))
        }
    }

    #[async_trait]
    impl AccessControlPlane for MetalBindingPlane {
        async fn record_host_key(&self, public_key_openssh: &str) -> Result<(), ControlPlaneError> {
            let _guard = self.in_flight.lock().await;
            let options = self.call_options()?;
            self.client
                .record_host_key_with_options(
                    RecordHostKeyRequest {
                        public_key_openssh: public_key_openssh.to_owned(),
                        ..Default::default()
                    },
                    options,
                )
                .await
                .map(|_| ())
                .map_err(|err| classify_control_plane_error(&err))
        }

        async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, ControlPlaneError> {
            let _guard = self.in_flight.lock().await;
            let options = self.call_options()?;
            let mut response = self
                .client
                .refresh_access_with_options(RefreshAccessRequest::default(), options)
                .await
                .map_err(|err| classify_control_plane_error(&err))?
                .into_owned();
            let access = response
                .access
                .as_option()
                .ok_or(ControlPlaneError::Retryable)
                .and_then(validate_access);
            if let Some(access) = response.access.as_option_mut() {
                drop(Zeroizing::new(std::mem::take(&mut access.peer_token)));
            }
            access
        }

        async fn allocate_peer_relay(
            &self,
            disco_keys: [String; 2],
            relay_generation: u32,
        ) -> Result<PeerRelayAllocation, ControlPlaneError> {
            let _guard = self.in_flight.lock().await;
            let options = self.call_options()?;
            let response = self
                .client
                .allocate_peer_relay_with_options(
                    AllocatePeerRelayRequest {
                        disco_keys: disco_keys.to_vec(),
                        relay_generation,
                        ..Default::default()
                    },
                    options,
                )
                .await
                .map_err(|err| classify_control_plane_error(&err))?
                .into_owned();
            Ok(PeerRelayAllocation {
                relay_generation: response.relay_generation,
                server_disco_key: response.server_disco_key,
                disco_keys: response.disco_keys,
                lamport_id: response.lamport_id,
                vni: response.vni,
                bind_lifetime_ns: response.bind_lifetime_ns,
                steady_state_lifetime_ns: response.steady_state_lifetime_ns,
                addr_ports: response.addr_ports,
            })
        }
    }

    fn classify_control_plane_error(err: &ConnectError) -> ControlPlaneError {
        match err.code {
            ErrorCode::FailedPrecondition | ErrorCode::PermissionDenied => {
                ControlPlaneError::Refused
            }
            _ => ControlPlaneError::Retryable,
        }
    }

    fn validate_access(
        access: &WorkspaceAccess,
    ) -> Result<WorkspaceAccessGrant, ControlPlaneError> {
        let mesh = access.mesh.as_option().map(|mesh| MeshFields {
            mesh_url: &mesh.mesh_url,
            org_id: &mesh.org_id,
            network_id: &mesh.network_id,
            node_name: &mesh.node_name,
        });
        let identity_files: Option<Vec<IdentityFileFields<'_>>> =
            access.identity_files.as_option().map(|files| {
                files
                    .files
                    .iter()
                    .map(|file| IdentityFileFields {
                        audience: &file.audience,
                        file_name: &file.file_name,
                    })
                    .collect()
            });
        let tailscale = access.tailscale.as_option().map(|ts| TailscaleFields {
            desired_state: &ts.desired_state,
            generation: ts.generation,
            provider: &ts.provider,
            control_url: &ts.control_url,
            auth_mode: &ts.auth_mode,
            client_id: &ts.client_id,
            audience: &ts.audience,
            tag: &ts.tag,
            accept_routes: ts.accept_routes,
            hostname: &ts.hostname,
        });
        WorkspaceAccessGrant::validate(
            &AccessFields {
                peer_token: &access.peer_token,
                peer_token_expires_at: access.peer_token_expires_at,
                operation_generation: access.operation_generation,
                coordinator_url: &access.coordinator_url,
                direct_udp_endpoints: &access.direct_udp_endpoints,
                peer_relay_endpoints: &access.peer_relay_endpoints,
                app_ports: &access.app_ports,
                mesh,
                identity_files,
                tailscale,
            },
            SystemTime::now(),
        )
        .map_err(|_| ControlPlaneError::Retryable)
    }

    struct MetalTailnetSshSplice {
        vsock_target: crate::manager::VmVsockTarget,
        joins: Arc<Semaphore>,
        shutdown: watch::Receiver<bool>,
    }

    #[async_trait]
    impl TailnetSshServer for MetalTailnetSshSplice {
        async fn serve(&self, stream: TailnetStream) {
            let Ok(_permit) = Arc::clone(&self.joins).try_acquire_owned() else {
                return;
            };
            let mut shutdown = self.shutdown.clone();
            let guest = tokio::select! {
                _ = shutdown.wait_for(|stopped| *stopped) => return,
                connected = tokio::time::timeout(
                    HOSTED_INGRESS_CONNECT,
                    crate::server::open_hybrid_vsock(
                        &self.vsock_target,
                        HOSTED_SSH_INGRESS_VSOCK_PORT,
                    ),
                ) => match connected {
                    Ok(Ok(guest)) => guest,
                    Ok(Err(error)) => {
                        tracing::warn!(
                            vsock_socket = %self.vsock_target.socket_path.display(),
                            error = %error,
                            "metal host tailnet could not reach guest SSH ingress"
                        );
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(
                            vsock_socket = %self.vsock_target.socket_path.display(),
                            "metal host tailnet timed out connecting to guest SSH ingress"
                        );
                        return;
                    }
                }
            };
            tokio::select! {
                _ = shutdown.wait_for(|stopped| *stopped) => {}
                _ = join_until_idle_waking(stream, guest, HOSTED_INGRESS_IDLE, || async {
                    Ok::<(), io::Error>(())
                }) => {}
            }
        }
    }

    /// Spawns the host-terminated direct-UDP workspace tailnet for one
    /// non-confidential VM, binding its exclusively leased UDP socket and
    /// splicing authenticated tailnet TCP `:22` into `vsock_target:7782`.
    pub fn spawn_vm_direct_udp_tailnet(
        cfg: &MetalTailnetConfig,
        vm_id: &str,
        pod_uid: &str,
        vsock_target: crate::manager::VmVsockTarget,
        daemon_token: Zeroizing<String>,
        lease: DirectUdpLease,
    ) -> anyhow::Result<MetalDirectUdpHandle> {
        let plane = Arc::new(MetalBindingPlane::new(cfg, daemon_token)?);
        let extra_roots_path = cfg.coordinator_extra_roots_dir.join("ca.crt");
        let derp_extra_roots = match std::fs::read(&extra_roots_path) {
            Ok(bytes) => codewire_tls::roots_from_pem(&bytes)
                .with_context(|| format!("parse extra roots {}", extra_roots_path.display()))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("read extra roots {}", extra_roots_path.display()));
            }
        };
        let platform = cfg.broker.as_ref().map(|broker| DaemonPlatform {
            coordinator: broker.coordinator().into(),
            mesh: broker.mesh().map(SocketAddr::from),
            derp_host: broker.derp().host().to_owned(),
            derp: broker.derp().address().into(),
            derp_extra_roots,
            dial: direct_ipv4_dial(),
            refusal: codewire_daemon::platform_refusal::PlatformRefusal::default(),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let udp_listen_addr = SocketAddr::V4(lease.bind_addr());
        let udp_socket = match lease.socket() {
            Some(socket) => socket,
            None => super::bind_exclusive_udp_at(lease.bind_addr()).with_context(|| {
                format!("bind exclusive direct-UDP socket on {udp_listen_addr}")
            })?,
        };
        let vm_id_owned = vm_id.to_owned();
        let pod_uid_owned = pod_uid.to_owned();
        let coordinator_extra_roots_dir = cfg.coordinator_extra_roots_dir.clone();

        let task = tokio::spawn(async move {
            if let Err(err) = run_vm_tailnet(
                plane,
                platform,
                coordinator_extra_roots_dir,
                pod_uid_owned,
                vsock_target,
                udp_listen_addr,
                udp_socket,
                shutdown_rx,
            )
            .await
            {
                tracing::error!(
                    vm_id = %vm_id_owned,
                    error = %format!("{err:#}"),
                    "metal host-terminated tailnet exited with error"
                );
            }
        });

        Ok(MetalDirectUdpHandle {
            lease,
            shutdown: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Spawns the per-VM Direct-UDP WireGuard peer inside
    /// `__metal-hosted-supervisor` (running in `cw-metal-holder`'s Pod netns)
    /// so active `cw shell` sessions survive `cw-metal-worker` restarts with
    /// zero dropped packets and zero WireGuard re-handshakes (#8109).
    pub fn spawn_supervisor_direct_udp_tailnet(
        spec: SupervisorDirectUdpSpec,
        vsock_socket: PathBuf,
    ) -> anyhow::Result<SupervisorDirectUdpHandle> {
        let daemon_token = Zeroizing::new(spec.daemon_token);
        let route_addr = spec
            .tailnet
            .broker
            .as_ref()
            .map(|b| b.binding)
            .or(spec.tailnet.binding_addr);
        let plane = Arc::new(MetalBindingPlane::new_from_parts(
            &spec.tailnet.binding_url,
            &spec.tailnet.binding_tls_roots_dir,
            route_addr,
            daemon_token,
        )?);
        let extra_roots_path = spec.tailnet.coordinator_extra_roots_dir.join("ca.crt");
        let derp_extra_roots = match std::fs::read(&extra_roots_path) {
            Ok(bytes) => codewire_tls::roots_from_pem(&bytes)
                .with_context(|| format!("parse extra roots {}", extra_roots_path.display()))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("read extra roots {}", extra_roots_path.display()));
            }
        };
        let platform = spec.tailnet.broker.as_ref().map(|broker| DaemonPlatform {
            coordinator: broker.coordinator,
            mesh: broker.mesh,
            derp_host: broker.derp_host.clone(),
            derp: broker.derp_addr,
            derp_extra_roots,
            dial: direct_ipv4_dial(),
            refusal: codewire_daemon::platform_refusal::PlatformRefusal::default(),
        });
        let udp_socket = super::bind_exclusive_udp_at(spec.bind_addr)
            .with_context(|| format!("bind exclusive direct-UDP socket on {}", spec.bind_addr))?;
        let udp_listen_addr = SocketAddr::V4(spec.bind_addr);
        let vsock_target = crate::manager::VmVsockTarget {
            root_dir: spec.vsock_root_dir,
            socket_path: vsock_socket,
            expected_uid: spec.expected_vsock_uid,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let vm_id_owned = spec.vm_id;
        let pod_uid_owned = spec.pod_uid;
        let coordinator_extra_roots_dir = spec.tailnet.coordinator_extra_roots_dir;

        let task = tokio::spawn(async move {
            if let Err(err) = run_vm_tailnet(
                plane,
                platform,
                coordinator_extra_roots_dir,
                pod_uid_owned,
                vsock_target,
                udp_listen_addr,
                udp_socket,
                shutdown_rx,
            )
            .await
            {
                tracing::error!(
                    vm_id = %vm_id_owned,
                    error = %format!("{err:#}"),
                    "supervisor direct-UDP tailnet exited with error"
                );
            }
        });

        Ok(SupervisorDirectUdpHandle {
            bind_addr: spec.bind_addr,
            shutdown: shutdown_tx,
            task,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_vm_tailnet(
        plane: Arc<MetalBindingPlane>,
        platform: Option<DaemonPlatform>,
        coordinator_extra_roots_dir: PathBuf,
        pod_uid: String,
        vsock_target: crate::manager::VmVsockTarget,
        udp_listen_addr: SocketAddr,
        udp_socket: Arc<std::net::UdpSocket>,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let mut backoff = BIND_INITIAL_BACKOFF;
        let (environment_id, initial_grant) = loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            match plane.fetch_bound_access(&pod_uid).await {
                Ok(Some(found)) => break found,
                Ok(None) | Err(ControlPlaneError::Retryable) => {
                    tokio::select! {
                        _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(BIND_MAX_BACKOFF);
                }
                Err(ControlPlaneError::Refused) => {
                    return Err(anyhow!(
                        "workspace binding permanently refused metal host tailnet for pod_uid {pod_uid}"
                    ));
                }
            }
        };

        let access_plane: Arc<dyn AccessControlPlane> = plane;
        let grants = AccessGrants::new(Arc::clone(&access_plane), initial_grant);
        let _keep_fresh = AbortOnDrop(tokio::spawn(grants.clone().keep_fresh(shutdown.clone())));
        let mut coordinator =
            PublicCoordinator::with_extra_roots_mount(&coordinator_extra_roots_dir, "ca.crt");
        if let Some(platform) = platform.as_ref() {
            coordinator = coordinator.on_platform(platform);
        }
        let ssh = Arc::new(MetalTailnetSshSplice {
            vsock_target,
            joins: Arc::new(Semaphore::new(HOSTED_INGRESS_MAX_JOINS)),
            shutdown: shutdown.clone(),
        });
        let (_no_ports, app_ports) = watch::channel(AppPorts::new());
        let config = DaemonTailnetConfig {
            environment_id,
            udp_listen_addr,
            inherited_udp_socket: Some(udp_socket),
            reserved_ports: BTreeSet::new(),
            platform,
            quiet: codewire_workspace_access::quiet::PlatformQuiet::new(),
        };
        daemon_tailnet::run(
            config,
            grants,
            access_plane,
            Arc::new(coordinator),
            ssh,
            app_ports,
            shutdown,
        )
        .await
        .context("run metal host-terminated workspace tailnet")
    }
}

#[cfg(feature = "hosted-guest")]
pub use host_tailnet::{
    MetalTailnetConfig, SupervisorBrokerConfig, SupervisorDirectUdpHandle, SupervisorDirectUdpSpec,
    SupervisorTailnetConfig, spawn_supervisor_direct_udp_tailnet, spawn_vm_direct_udp_tailnet,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_from_env_is_fail_closed_when_advertise_ip_unset() {
        let cfg = DirectUdpConfig::from_env_lookup(|_| None).expect("parse unset");
        assert!(cfg.is_none());
    }

    #[test]
    fn config_rejects_unspecified_or_invalid_port_range() {
        let err = DirectUdpConfig::from_env_lookup(|k| match k {
            CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV => Some("0.0.0.0".into()),
            _ => None,
        })
        .expect_err("unspecified IP must be rejected");
        assert!(err.to_string().contains("routable unicast"));

        let err = DirectUdpConfig::from_env_lookup(|k| match k {
            CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV => Some("203.0.113.39".into()),
            CW_METAL_DIRECT_UDP_PORT_START_ENV => Some("500".into()),
            _ => None,
        })
        .expect_err("privileged port must be rejected");
        assert!(err.to_string().contains(">= 1024"));

        let err = DirectUdpConfig::from_env_lookup(|k| match k {
            CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV => Some("203.0.113.39".into()),
            CW_METAL_DIRECT_UDP_PORT_START_ENV => Some("40000".into()),
            CW_METAL_DIRECT_UDP_PORT_END_ENV => Some("39999".into()),
            _ => None,
        })
        .expect_err("inverted port range must be rejected");
        assert!(err.to_string().contains(">="));
    }

    /// Picks a per-process, per-call loopback IPv4 address in `127.0.0.0/8` on
    /// Linux so parallel nextest processes do not collide on `127.0.0.1`.
    /// Falls back to `127.0.0.1` when non-`.1` loopback addresses are unavailable.
    fn isolated_loopback_ip(slot: u16) -> Ipv4Addr {
        #[cfg(target_os = "linux")]
        {
            let mixed = std::process::id().wrapping_mul(2_654_435_761)
                ^ u32::from(slot).wrapping_mul(40_503);
            let [_, b1, b2, b3] = mixed.to_be_bytes();
            let candidate = Ipv4Addr::new(127, b1.clamp(1, 254), b2, b3.clamp(1, 254));
            if UdpSocket::bind(SocketAddrV4::new(candidate, 0)).is_ok() {
                return candidate;
            }
        }
        let _ = slot;
        Ipv4Addr::LOCALHOST
    }

    /// Finds `count` contiguous free UDP ports on an isolated loopback address
    /// outside the OS ephemeral port range (`32768..=65535`) by binding all
    /// `count` sockets simultaneously before releasing them.
    fn reserve_free_udp_port_range(count: u16) -> (Ipv4Addr, u16, u16) {
        use std::sync::atomic::{AtomicU16, Ordering};

        const RANGE_START: u16 = 20_000;
        const RANGE_SPAN: u16 = 11_000; // 20_000..31_000, below Linux/macOS ephemeral ranges
        static NEXT_CALL: AtomicU16 = AtomicU16::new(1);

        let call_slot = NEXT_CALL.fetch_add(1, Ordering::Relaxed);
        let bind_ip = isolated_loopback_ip(call_slot);

        let pid_seed = u16::try_from(std::process::id() % u32::from(RANGE_SPAN))
            .unwrap_or(0)
            .wrapping_mul(17);
        let base_offset =
            pid_seed.wrapping_add(call_slot.wrapping_mul(count.saturating_add(1))) % RANGE_SPAN;

        for step in 0..RANGE_SPAN {
            let start = RANGE_START + ((base_offset + step) % (RANGE_SPAN - count));
            let mut probes = Vec::with_capacity(usize::from(count));
            let mut all_bound = true;
            for offset in 0..count {
                match bind_exclusive_udp_at(SocketAddrV4::new(bind_ip, start + offset)) {
                    Ok(sock) => probes.push(sock),
                    Err(_) => {
                        all_bound = false;
                        break;
                    }
                }
            }
            if all_bound {
                drop(probes);
                return (bind_ip, start, start + count - 1);
            }
        }
        panic!(
            "failed to find {count} contiguous free UDP ports on {bind_ip} in {RANGE_START}..{}",
            RANGE_START + RANGE_SPAN
        );
    }

    #[test]
    fn port_pool_allocates_exclusive_sockets_and_releases_on_drop() {
        let (bind_ip, start, end) = reserve_free_udp_port_range(2);

        let pool = DirectUdpPortPool::new_with_cooldown(
            DirectUdpConfig {
                advertise_ip: "203.0.113.39".parse().unwrap(),
                bind_ip,
                port_start: start,
                port_end: end,
            },
            Duration::ZERO,
        )
        .unwrap();

        let lease1 = pool.allocate().expect("first lease");
        assert_eq!(pool.active_leases(), 1);
        assert_eq!(
            lease1.advertise_endpoint(),
            format!("203.0.113.39:{}", lease1.port())
        );

        // Exclusive bind: a second raw bind on the same port must fail.
        assert!(
            UdpSocket::bind(lease1.bind_addr()).is_err(),
            "leased direct-UDP port must be exclusively bound"
        );

        let lease2 = pool.allocate().expect("second lease");
        assert_ne!(lease1.port(), lease2.port());
        assert_eq!(pool.active_leases(), 2);

        // Pool exhausted on 3rd allocation.
        assert!(matches!(
            pool.allocate(),
            Err(WorkerError::CapacityExhausted(_))
        ));

        let freed_port = lease1.port();
        drop(lease1);
        assert_eq!(pool.active_leases(), 1);

        let lease3 = pool.allocate().expect("re-allocated freed port");
        assert_eq!(lease3.port(), freed_port);
        drop(lease2);
        drop(lease3);
        assert_eq!(pool.active_leases(), 0);
    }

    #[test]
    fn port_pool_enforces_reuse_cooldown_before_reallocating_port() {
        let (bind_ip, port, _) = reserve_free_udp_port_range(1);

        let pool = DirectUdpPortPool::new_with_cooldown(
            DirectUdpConfig {
                advertise_ip: "203.0.113.39".parse().unwrap(),
                bind_ip,
                port_start: port,
                port_end: port,
            },
            Duration::from_millis(80),
        )
        .unwrap();

        let lease1 = pool.allocate().expect("initial lease");
        assert_eq!(lease1.port(), port);
        drop(lease1);
        assert_eq!(pool.active_leases(), 0);

        // Immediately after release, the port is held in cooldown to prevent
        // EADDRINUSE races while the previous supervisor closes its socket.
        assert!(
            matches!(pool.allocate(), Err(WorkerError::CapacityExhausted(_))),
            "released port must not be reallocated before cooldown expires"
        );

        std::thread::sleep(Duration::from_millis(120));
        let lease2 = pool.allocate().expect("re-allocated after cooldown");
        assert_eq!(lease2.port(), port);
    }

    #[test]
    fn parse_direct_udp_endpoint_fails_closed_on_invalid_inputs() {
        assert_eq!(
            parse_direct_udp_endpoint("203.0.113.39:41641")
                .unwrap()
                .to_string(),
            "203.0.113.39:41641"
        );
        for bad in [
            "",
            "not-an-addr",
            "203.0.113.39:0",
            "0.0.0.0:41641",
            "224.0.0.1:41641",
            "[::]:41641",
        ] {
            assert!(
                parse_direct_udp_endpoint(bad).is_err(),
                "expected invalid endpoint {bad:?} to fail closed"
            );
        }
    }

    #[cfg(all(feature = "hosted-guest", target_os = "linux"))]
    #[tokio::test]
    async fn host_tailnet_ssh_splice_connects_hybrid_vsock_and_preserves_banner() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("cw-210042");
        std::fs::create_dir(&root_dir).unwrap();
        let socket_path = root_dir.join("vsock.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut req = [0_u8; 13];
            peer.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"CONNECT 7782\n");
            // Reply with hybrid-vsock OK and an immediately queued SSH banner
            // in the same write to ensure the handshake does not consume it.
            peer.write_all(b"OK 7782\nSSH-2.0-OpenSSH_9.6\r\n")
                .await
                .unwrap();
            let mut ping = [0_u8; 4];
            peer.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            // Keep listener alive for the mismatched-UID check.
            listener
        });

        let target = crate::manager::VmVsockTarget {
            root_dir: root_dir.clone(),
            socket_path: socket_path.clone(),
            expected_uid: crate::fs_guard::current_euid(),
        };
        let mut guest =
            crate::server::open_hybrid_vsock(&target, crate::types::HOSTED_SSH_INGRESS_VSOCK_PORT)
                .await
                .expect("confined hybrid-vsock SSH ingress must succeed");

        let mut banner = [0_u8; 21];
        guest.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.6\r\n");
        guest.write_all(b"ping").await.unwrap();
        let _listener = server.await.unwrap();

        // Regression guard: passing a mismatched peer UID must fail closed.
        let wrong_uid = crate::manager::VmVsockTarget {
            root_dir,
            socket_path,
            expected_uid: crate::fs_guard::current_euid().wrapping_add(1),
        };
        let err = crate::server::open_hybrid_vsock(
            &wrong_uid,
            crate::types::HOSTED_SSH_INGRESS_VSOCK_PORT,
        )
        .await
        .expect_err("mismatched peer UID must be rejected");
        assert!(
            err.to_string().contains("UID") || err.to_string().contains("uid"),
            "unexpected error: {err}"
        );
    }
}
