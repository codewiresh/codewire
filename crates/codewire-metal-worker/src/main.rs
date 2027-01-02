//! `cw-metal-worker` daemon entrypoint (#8109).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::Parser;
use codewire_metal_worker::cgroup::LinuxCgroupV2Manager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::DEFAULT_WORKER_MEMORY_HEADROOM_MIB;
use codewire_metal_worker::migration::EpochVerifier;
use codewire_metal_worker::migration_mux::{
    CW_METAL_MIGRATION_MUX_ENV, CW_METAL_MIGRATION_MUX_POOL_SIZE_ENV,
    CW_METAL_MIGRATION_MUX_PORT_ENV, DEFAULT_MIGRATION_MUX_POOL_SIZE, DEFAULT_MIGRATION_MUX_PORT,
    MigrationMuxClientPool, MigrationMuxServer,
};
use codewire_metal_worker::migration_tunnel::{
    DEFAULT_MIGRATION_PORT_END, DEFAULT_MIGRATION_PORT_START,
};
use codewire_metal_worker::mtls::{
    AuthorizedMtlsPeer, CW_METAL_TLS_ALLOWED_CONTROL_SANS_ENV, CW_METAL_TLS_ALLOWED_EDGE_SANS_ENV,
    CW_METAL_TLS_ALLOWED_PEER_SANS_ENV, CW_METAL_TLS_PEER_ROLE_SANS_ENV,
    CW_METAL_TLS_PEER_SERVER_NAME_ENV, MtlsAuthorizer,
};
use codewire_metal_worker::netns::LinuxNetnsManager;
use codewire_metal_worker::nvme_cache::NvmeChunkCache;
use codewire_metal_worker::nvme_evictor::{
    NvmeEvictorConfig, NvmePressureEvictor, UffdChunkEvictionTier,
};
use codewire_metal_worker::server::{
    ServerState, build_metrics_router, build_mtls_router, build_router, resolve_control_listen_addr,
};
use codewire_metal_worker::tap_ebpf::{
    DEFAULT_EGRESS_PROXY_IP, DEFAULT_EGRESS_PROXY_PORT, DEFAULT_NODE_IP, TapIsolationConfig,
    TapIsolationEnforcer,
};
use codewire_metal_worker::uffd_peer::PeerTlsConfig;
use codewire_metal_worker::uid_pool::{DEFAULT_UID_BASE, DEFAULT_UID_REUSE_COOLDOWN};
use codewire_metal_worker::vmm::CloudHypervisorBackend;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsListener};

const DEFAULT_METRICS_ADDR: &str = "0.0.0.0:9461";
const CW_METAL_R2_AUTH_TOKEN_ENV: &str = "CW_METAL_R2_AUTH_TOKEN";
const CW_METAL_NVME_CACHE_DIR_ENV: &str = "CW_METAL_NVME_CACHE_DIR";
const CW_METAL_NVME_CACHE_MAX_BYTES_ENV: &str = "CW_METAL_NVME_CACHE_MAX_BYTES";
const DEFAULT_NVME_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Parser)]
#[command(name = "cw-metal-worker")]
#[command(about = "Bare-metal Talos worker daemon for confined Cloud Hypervisor VMMs")]
struct Cli {
    #[arg(long)]
    node_name: Option<String>,

    #[arg(long)]
    listen_addr: Option<SocketAddr>,

    /// Dedicated listen address for Prometheus `GET /metrics` (default `0.0.0.0:9461`).
    #[arg(long)]
    metrics_addr: Option<SocketAddr>,

    #[arg(long)]
    state_root: Option<PathBuf>,

    #[arg(long)]
    cgroup_root: Option<PathBuf>,

    #[arg(long)]
    netns_dir: Option<PathBuf>,

    #[arg(long)]
    cloud_hypervisor_binary: Option<PathBuf>,

    #[arg(long)]
    kernel_path: Option<PathBuf>,

    #[arg(long)]
    snapshot_root: Option<PathBuf>,

    #[arg(long)]
    total_vcpus: Option<u32>,

    #[arg(long)]
    total_memory_mib: Option<u32>,

    /// Base memory headroom (MiB) reserved for the worker daemon and kernel overhead.
    #[arg(long)]
    memory_headroom_mib: Option<u32>,

    #[arg(long)]
    max_vms: Option<u32>,

    #[arg(long)]
    uid_base: Option<u32>,

    /// Shared bearer token authenticating `MetalDriver` control-plane calls.
    #[arg(long)]
    auth_token: Option<String>,

    /// Optional hex-encoded Ed25519 public key used to verify `EpochCertificate`s
    /// before unpausing a live-migrated target VM (Guardrail #4).
    #[arg(long)]
    epoch_verifier_pubkey: Option<String>,

    /// Optional comma-separated hex-encoded Ed25519 public keys trusted for
    /// zero-RTT local data-plane capability token verification
    /// (`CW_METAL_CAPABILITY_VERIFIER_PUBKEYS`). Falls back to
    /// `epoch_verifier_pubkey` with strict domain separation when unset.
    #[arg(long)]
    capability_verifier_pubkeys: Option<String>,

    /// Optional local IP for binding one-shot encrypted `cwmig://` migration
    /// tunnels (defaults to `listen_addr.ip()`).
    #[arg(long)]
    migration_bind_ip: Option<IpAddr>,

    /// Optional peer-routable IP advertised to source workers for `cwmig://`
    /// migration tunnels (defaults to `migration_bind_ip`, or `127.0.0.1` when
    /// unspecified).
    #[arg(long)]
    migration_advertise_ip: Option<IpAddr>,

    /// Optional separate bearer token for worker-to-worker UFFD chunk fetches.
    #[arg(long)]
    peer_auth_token: Option<String>,

    /// Optional PEM server certificate chain path for TLS/mTLS termination.
    #[arg(long)]
    tls_cert_path: Option<PathBuf>,

    /// Optional PEM server private key path for TLS/mTLS termination.
    #[arg(long)]
    tls_key_path: Option<PathBuf>,

    /// Optional PEM client CA bundle path enabling mandatory mTLS verification.
    #[arg(long)]
    tls_client_ca_path: Option<PathBuf>,

    /// Comma-separated exact DNS/URI SANs authorized as control-plane callers
    /// when mTLS is enabled (defaults to `codewire-orchestration`).
    #[arg(long)]
    tls_allowed_control_sans: Option<String>,

    /// Comma-separated exact DNS/URI SANs authorized as peer `cw-metal-worker`
    /// callers (snapshot manifest/chunk routes only) when mTLS is enabled.
    #[arg(long)]
    tls_allowed_peer_sans: Option<String>,

    /// Comma-separated exact DNS/URI SANs authorized as least-privilege Edge
    /// data-plane gateways (tunnel routes only, capability token required).
    #[arg(long)]
    tls_allowed_edge_sans: Option<String>,

    /// Comma-separated role-scoped DNS or SPIFFE URI SANs authorized as peer
    /// `cw-metal-worker` callers alongside per-node SANs (`CW_METAL_TLS_PEER_ROLE_SANS`).
    #[arg(long)]
    tls_peer_role_sans: Option<String>,

    /// Optional non-wildcard DNS server name verified when fetching from peer
    /// `cw-metal-worker` endpoints addressed by Pod IP (`CW_METAL_TLS_PEER_SERVER_NAME`).
    #[arg(long)]
    tls_peer_server_name: Option<String>,

    /// Start of inclusive TCP port range for `cwmig://` listeners (default 9444; 0 = ephemeral).
    #[arg(long)]
    migration_port_start: Option<u16>,

    /// Inclusive end of TCP port range for `cwmig://` listeners (default 9460).
    #[arg(long)]
    migration_port_end: Option<u16>,

    /// Enable multiplexed mTLS HTTP/2 migration transport (`cwmig-h2://`) while
    /// preserving legacy `cwmig://` dual-accept (`CW_METAL_MIGRATION_MUX`).
    #[arg(long)]
    migration_mux: Option<bool>,

    /// Listen port for the multiplexed mTLS HTTP/2 migration server (default 9444).
    #[arg(long)]
    migration_mux_port: Option<u16>,

    /// Per-peer persistent H2 connection pool size for `cwmig-h2://` (default 4).
    #[arg(long)]
    migration_mux_pool_size: Option<usize>,

    /// Optional TLS server name verified on peer `cwmig-h2://` connections.
    #[arg(long)]
    migration_mux_server_name: Option<String>,

    /// Optional bearer token for authenticating against the internal R2 HTTP
    /// gateway during AEAD UFFD snapshot uploads and lazy wakes.
    #[arg(long)]
    r2_auth_token: Option<String>,

    /// Optional local directory for the bounded LRU NVMe UFFD chunk cache.
    #[arg(long)]
    nvme_cache_dir: Option<PathBuf>,

    /// Maximum size in bytes for the bounded LRU NVMe UFFD chunk cache
    /// (defaults to 16 GiB when `--nvme-cache-dir` / `CW_METAL_NVME_CACHE_DIR`
    /// is configured).
    #[arg(long)]
    nvme_cache_max_bytes: Option<u64>,

    /// Runtime transport zone for this worker node (e.g. `example-zone`),
    /// overriding `CW_METAL_TRANSPORT_ZONE`.
    #[arg(long)]
    transport_zone: Option<String>,

    /// Public/routable direct-UDP advertise IP for per-VM host-terminated
    /// tailnet endpoints (`CW_METAL_DIRECT_UDP_ADVERTISE_IP`). Unset keeps
    /// direct UDP disabled (fail-closed).
    #[arg(long)]
    direct_udp_advertise_ip: Option<IpAddr>,

    /// Local IPv4 bind address for per-VM direct-UDP sockets
    /// (`CW_METAL_DIRECT_UDP_BIND_IP`, defaults to `0.0.0.0`).
    #[arg(long)]
    direct_udp_bind_ip: Option<Ipv4Addr>,

    /// Inclusive start of the per-VM direct-UDP port range
    /// (`CW_METAL_DIRECT_UDP_PORT_START`, defaults to `32000`).
    #[arg(long)]
    direct_udp_port_start: Option<u16>,

    /// Inclusive end of the per-VM direct-UDP port range
    /// (`CW_METAL_DIRECT_UDP_PORT_END`, defaults to `60999`).
    #[arg(long)]
    direct_udp_port_end: Option<u16>,

    /// Optional Unix domain socket path for `cw-metal-holder`
    /// (`CW_METAL_HOLDER_SOCKET`) enabling zero-disruption worker upgrades.
    #[arg(long)]
    holder_socket: Option<PathBuf>,
}

impl std::fmt::Debug for Cli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cli")
            .field("node_name", &self.node_name)
            .field("listen_addr", &self.listen_addr)
            .field("metrics_addr", &self.metrics_addr)
            .field("state_root", &self.state_root)
            .field("cgroup_root", &self.cgroup_root)
            .field("netns_dir", &self.netns_dir)
            .field("cloud_hypervisor_binary", &self.cloud_hypervisor_binary)
            .field("kernel_path", &self.kernel_path)
            .field("snapshot_root", &self.snapshot_root)
            .field("total_vcpus", &self.total_vcpus)
            .field("total_memory_mib", &self.total_memory_mib)
            .field("memory_headroom_mib", &self.memory_headroom_mib)
            .field("max_vms", &self.max_vms)
            .field("uid_base", &self.uid_base)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("epoch_verifier_pubkey", &self.epoch_verifier_pubkey)
            .field(
                "capability_verifier_pubkeys",
                &self.capability_verifier_pubkeys,
            )
            .field("migration_bind_ip", &self.migration_bind_ip)
            .field("migration_advertise_ip", &self.migration_advertise_ip)
            .field(
                "peer_auth_token",
                &self.peer_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("tls_client_ca_path", &self.tls_client_ca_path)
            .field("tls_allowed_control_sans", &self.tls_allowed_control_sans)
            .field("tls_allowed_peer_sans", &self.tls_allowed_peer_sans)
            .field("tls_allowed_edge_sans", &self.tls_allowed_edge_sans)
            .field("tls_peer_role_sans", &self.tls_peer_role_sans)
            .field("tls_peer_server_name", &self.tls_peer_server_name)
            .field("migration_port_start", &self.migration_port_start)
            .field("migration_port_end", &self.migration_port_end)
            .field("migration_mux", &self.migration_mux)
            .field("migration_mux_port", &self.migration_mux_port)
            .field("migration_mux_pool_size", &self.migration_mux_pool_size)
            .field("migration_mux_server_name", &self.migration_mux_server_name)
            .field(
                "r2_auth_token",
                &self.r2_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("nvme_cache_dir", &self.nvme_cache_dir)
            .field("nvme_cache_max_bytes", &self.nvme_cache_max_bytes)
            .field("transport_zone", &self.transport_zone)
            .field("direct_udp_advertise_ip", &self.direct_udp_advertise_ip)
            .field("direct_udp_bind_ip", &self.direct_udp_bind_ip)
            .field("direct_udp_port_start", &self.direct_udp_port_start)
            .field("direct_udp_port_end", &self.direct_udp_port_end)
            .field("holder_socket", &self.holder_socket)
            .finish()
    }
}

fn env_or<T, F>(cli_value: Option<T>, env_key: &str, default: T, parse: F) -> anyhow::Result<T>
where
    F: FnOnce(&str) -> anyhow::Result<T>,
{
    if let Some(value) = cli_value {
        return Ok(value);
    }
    match std::env::var(env_key) {
        Ok(raw) if !raw.trim().is_empty() => {
            parse(raw.trim()).with_context(|| format!("parse {env_key}"))
        }
        _ => Ok(default),
    }
}

fn main() -> anyhow::Result<()> {
    // Handle the synchronous, zero-Tokio pre-isolated VMM netns launcher
    // helper before constructing a Tokio runtime so each VM launcher stays a
    // single lightweight thread inside its isolated empty netns (#8109, #8574).
    #[cfg(feature = "hosted-guest")]
    if std::env::args().nth(1).as_deref()
        == Some(codewire_metal_worker::hosted_guest_launcher::VMM_NETNS_LAUNCHER_ARG)
    {
        use std::io::Write as _;

        match codewire_metal_worker::hosted_guest_launcher::run_vmm_netns_launcher_from_args() {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("VMM netns launcher failed: {err:#}");
                let _ = std::io::stderr().flush();
                std::process::exit(1);
            }
        }
    }

    // Run the per-VM hosted supervisor on a single-threaded Tokio runtime so
    // each VM never spawns `num_cpus` worker threads (e.g. 64-128 on EPYC).
    #[cfg(feature = "hosted-guest")]
    if std::env::args().nth(1).as_deref()
        == Some(codewire_metal_worker::hosted_guest::HOSTED_SUPERVISOR_ARG)
    {
        use std::io::Write as _;

        let result = run_supervisor_runtime_and_detach(
            codewire_metal_worker::hosted_guest::run_hosted_supervisor_from_stdin(),
        )?;
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        match result {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("hosted guest supervisor failed: {err:#}");
                let _ = std::io::stderr().flush();
                std::process::exit(1);
            }
        }
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build Tokio runtime")?
        .block_on(async_main())
}

#[cfg(feature = "hosted-guest")]
fn configure_supervisor_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // Cap glibc to 1 heap arena so per-VM supervisor processes never create
        // per-blocking-thread 64 MiB arenas on high-core-count bare-metal nodes.
        // SAFETY: `mallopt(M_ARENA_MAX, 1)` takes scalar integers before Tokio
        // spawns any threads.
        let _ = unsafe { libc::mallopt(libc::M_ARENA_MAX, 1) };
    }
}

#[cfg(feature = "hosted-guest")]
fn run_supervisor_runtime_and_detach<F, T>(fut: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = T>,
{
    configure_supervisor_allocator();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .context("build single-threaded supervisor Tokio runtime")?;
    let result = runtime.block_on(fut);
    // Detach without blocking on `tokio::io::stdin()`'s spawn_blocking reader
    // thread so vm.stop() / hibernate exits immediately instead of waiting
    // until the parent's SIGKILL timeout (#8109).
    runtime.shutdown_background();
    Ok(result)
}

async fn async_main() -> anyhow::Result<()> {
    let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
    let tracing_guard = match codewire_server_core::obs::init_with_traces_for_service(
        "codewire-metal-worker",
        otlp_endpoint.as_deref(),
        "info",
    ) {
        Ok(guard) => guard,
        Err(err) => {
            codewire_server_core::obs::init_logs();
            return Err(err).context("initialize cw-metal-worker OpenTelemetry tracing");
        }
    };

    let result = run_worker().await;
    tracing_guard.shutdown().await;
    result
}

async fn run_worker() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    spawn_pid1_orphan_zombie_reaper();
    #[cfg(target_os = "linux")]
    match codewire_metal_holder::rlimit::raise_nofile_rlimit(
        codewire_metal_holder::rlimit::MIN_NOFILE_SOFT_LIMIT,
    ) {
        Ok((soft, hard)) => {
            tracing::info!(
                nofile_soft = soft,
                nofile_hard = hard,
                "configured cw-metal-worker RLIMIT_NOFILE"
            );
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed raising cw-metal-worker RLIMIT_NOFILE");
        }
    }

    let cli = Cli::parse();
    let node_name = env_or(
        cli.node_name,
        "CW_METAL_NODE_NAME",
        "metal-v2-node".to_owned(),
        |s| Ok(s.to_owned()),
    )?;
    let explicit_listen_addr: Option<SocketAddr> = match cli.listen_addr {
        Some(addr) => Some(addr),
        None => match std::env::var("CW_METAL_LISTEN_ADDR") {
            Ok(raw) if !raw.trim().is_empty() => {
                Some(raw.trim().parse().context("parse CW_METAL_LISTEN_ADDR")?)
            }
            _ => None,
        },
    };
    let pod_ip: Option<IpAddr> = [
        "CW_METAL_WORKER_IP",
        "POD_IP",
        "CW_METAL_MIGRATION_ADVERTISE_IP",
    ]
    .into_iter()
    .find_map(|key| {
        std::env::var(key)
            .ok()
            .and_then(|raw| raw.trim().parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
    });
    let allow_loopback_listen = std::env::var("CW_METAL_ALLOW_LOOPBACK_LISTEN")
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        });
    let listen_addr =
        resolve_control_listen_addr(explicit_listen_addr, pod_ip, allow_loopback_listen)
            .context("resolve cw-metal-worker control API listen address")?;
    if explicit_listen_addr.is_some_and(|addr| addr.ip().is_unspecified()) {
        tracing::warn!(
            resolved_listen_addr = %listen_addr,
            "upgraded unspecified CW_METAL_LISTEN_ADDR to Pod IP so control API is never exposed on loopback"
        );
    }
    let metrics_addr: SocketAddr = env_or(
        cli.metrics_addr,
        "CW_METAL_METRICS_ADDR",
        DEFAULT_METRICS_ADDR.parse()?,
        |s| s.parse().map_err(Into::into),
    )?;
    anyhow::ensure!(
        metrics_addr.port() == 0 || listen_addr.port() == 0 || metrics_addr != listen_addr,
        "CW_METAL_METRICS_ADDR ({metrics_addr}) must not match CW_METAL_LISTEN_ADDR ({listen_addr})"
    );
    let state_root = env_or(
        cli.state_root,
        "CW_METAL_STATE_ROOT",
        PathBuf::from("/var/lib/cw-metal-worker"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let cgroup_root = env_or(
        cli.cgroup_root,
        "CW_METAL_CGROUP_ROOT",
        PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let netns_dir = env_or(
        cli.netns_dir,
        "CW_METAL_NETNS_DIR",
        PathBuf::from("/run/netns"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let cloud_hypervisor_binary = env_or(
        cli.cloud_hypervisor_binary,
        "CW_METAL_CH_BINARY",
        PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let kernel_path = env_or(
        cli.kernel_path,
        "CW_METAL_KERNEL_PATH",
        PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let snapshot_root = env_or(
        cli.snapshot_root,
        "CW_METAL_SNAPSHOT_ROOT",
        PathBuf::from("/var/lib/cw-metal-worker/snapshots"),
        |s| Ok(PathBuf::from(s)),
    )?;
    let total_vcpus = env_or(cli.total_vcpus, "CW_METAL_TOTAL_VCPUS", 128, |s| {
        s.parse().map_err(Into::into)
    })?;
    let total_memory_mib = env_or(
        cli.total_memory_mib,
        "CW_METAL_TOTAL_MEMORY_MIB",
        262_144,
        |s| s.parse().map_err(Into::into),
    )?;
    let memory_headroom_mib = env_or(
        cli.memory_headroom_mib,
        "CW_METAL_MEMORY_HEADROOM_MIB",
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        |s| s.parse().map_err(Into::into),
    )?;
    let memory_overcommit_ratio = match std::env::var(
        codewire_metal_worker::memory_budget::CW_METAL_MEMORY_OVERCOMMIT_RATIO_ENV,
    ) {
        Ok(raw) => codewire_metal_worker::memory_budget::MemoryOvercommitRatio::parse(&raw)
            .map_err(|msg| {
                anyhow::anyhow!(
                    "{}: {msg}",
                    codewire_metal_worker::memory_budget::CW_METAL_MEMORY_OVERCOMMIT_RATIO_ENV
                )
            })?,
        Err(std::env::VarError::NotPresent) => {
            codewire_metal_worker::memory_budget::MemoryOvercommitRatio::ONE
        }
        Err(err) => anyhow::bail!(
            "read {}: {err}",
            codewire_metal_worker::memory_budget::CW_METAL_MEMORY_OVERCOMMIT_RATIO_ENV
        ),
    };
    let cpu_overcommit_ratio =
        codewire_metal_worker::cpu_budget::CpuOvercommitRatio::from_env_lookup(|key| {
            std::env::var(key)
        })
        .map_err(anyhow::Error::msg)?;
    let balloon_reclaimer_config =
        codewire_metal_worker::balloon_reclaimer::BalloonReclaimerConfig::from_env(
            memory_overcommit_ratio,
        )
        .map_err(|msg| anyhow::anyhow!("configure closed-loop virtio-balloon reclaimer: {msg}"))?;
    let max_vms = env_or(cli.max_vms, "CW_METAL_MAX_VMS", 1_500, |s| {
        s.parse().map_err(Into::into)
    })?;
    let uid_base = env_or(cli.uid_base, "CW_METAL_UID_BASE", DEFAULT_UID_BASE, |s| {
        s.parse().map_err(Into::into)
    })?;
    let auth_token = env_or(cli.auth_token, "CW_METAL_AUTH_TOKEN", String::new(), |s| {
        Ok(s.to_owned())
    })?;
    anyhow::ensure!(
        !auth_token.trim().is_empty(),
        "CW_METAL_AUTH_TOKEN or --auth-token must be non-empty"
    );

    let config = WorkerConfig {
        node_name,
        state_root,
        kernel_path,
        snapshot_root,
        total_vcpus,
        total_memory_mib,
        max_vms,
        uid_base,
    };

    let epoch_verifier_pubkey = env_or(
        cli.epoch_verifier_pubkey,
        "CW_METAL_EPOCH_VERIFIER_PUBKEY",
        String::new(),
        |s| Ok(s.to_owned()),
    )?;
    let epoch_verifier = if epoch_verifier_pubkey.trim().is_empty() {
        tracing::warn!(
            "CW_METAL_EPOCH_VERIFIER_PUBKEY is unset; inline workspace binding is disabled and VM creates will fall back to BindWorkspace"
        );
        None
    } else {
        Some(
            EpochVerifier::from_public_key_hex(epoch_verifier_pubkey.trim())
                .context("parse CW_METAL_EPOCH_VERIFIER_PUBKEY")?,
        )
    };

    let capability_verifier_pubkeys = opt_env_string(
        cli.capability_verifier_pubkeys,
        codewire_metal_worker::server_capability::CW_METAL_CAPABILITY_VERIFIER_PUBKEYS_ENV,
    );
    let capability_verifier =
        codewire_metal_worker::server_capability::parse_capability_verifier_from_config(
            capability_verifier_pubkeys.as_deref(),
            epoch_verifier.as_ref(),
        )
        .context("parse CW_METAL_CAPABILITY_VERIFIER_PUBKEYS")?;

    let migration_bind_ip: IpAddr = env_or(
        cli.migration_bind_ip,
        "CW_METAL_MIGRATION_BIND_IP",
        listen_addr.ip(),
        |s| s.parse().map_err(Into::into),
    )?;
    let default_advertise_ip = if migration_bind_ip.is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        migration_bind_ip
    };
    let migration_advertise_ip: IpAddr = env_or(
        cli.migration_advertise_ip,
        "CW_METAL_MIGRATION_ADVERTISE_IP",
        default_advertise_ip,
        |s| s.parse().map_err(Into::into),
    )?;
    let migration_port_start: u16 = env_or(
        cli.migration_port_start,
        "CW_METAL_MIGRATION_PORT_START",
        DEFAULT_MIGRATION_PORT_START,
        |s| s.parse().map_err(Into::into),
    )?;
    let migration_port_end: u16 = env_or(
        cli.migration_port_end,
        "CW_METAL_MIGRATION_PORT_END",
        DEFAULT_MIGRATION_PORT_END,
        |s| s.parse().map_err(Into::into),
    )?;
    let migration_mux_enabled: bool = env_or(
        cli.migration_mux,
        CW_METAL_MIGRATION_MUX_ENV,
        false,
        |s| match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => anyhow::bail!("expected boolean (true/false/1/0), got {s:?}"),
        },
    )?;
    let migration_mux_port: u16 = env_or(
        cli.migration_mux_port,
        CW_METAL_MIGRATION_MUX_PORT_ENV,
        DEFAULT_MIGRATION_MUX_PORT,
        |s| s.parse().map_err(Into::into),
    )?;
    let migration_mux_pool_size: usize = env_or(
        cli.migration_mux_pool_size,
        CW_METAL_MIGRATION_MUX_POOL_SIZE_ENV,
        DEFAULT_MIGRATION_MUX_POOL_SIZE,
        |s| s.parse().map_err(Into::into),
    )?;
    let migration_mux_server_name = opt_env_string(
        cli.migration_mux_server_name,
        "CW_METAL_MIGRATION_MUX_SERVER_NAME",
    );
    let peer_auth_token = env_or(
        cli.peer_auth_token,
        "CW_METAL_PEER_AUTH_TOKEN",
        auth_token.clone(),
        |s| Ok(s.to_owned()),
    )?;
    let uffd_storage = resolve_uffd_storage_config(
        cli.r2_auth_token,
        cli.nvme_cache_dir,
        cli.nvme_cache_max_bytes,
        |key| std::env::var(key).ok(),
    )?;

    let tls_cert_path = opt_env_path(cli.tls_cert_path, "CW_METAL_TLS_CERT_PATH");
    let tls_key_path = opt_env_path(cli.tls_key_path, "CW_METAL_TLS_KEY_PATH");
    let tls_client_ca_path = opt_env_path(cli.tls_client_ca_path, "CW_METAL_TLS_CLIENT_CA_PATH");
    let tls_allowed_control_sans = opt_env_string(
        cli.tls_allowed_control_sans,
        CW_METAL_TLS_ALLOWED_CONTROL_SANS_ENV,
    );
    let tls_allowed_peer_sans = opt_env_string(
        cli.tls_allowed_peer_sans,
        CW_METAL_TLS_ALLOWED_PEER_SANS_ENV,
    );
    let tls_allowed_edge_sans = opt_env_string(
        cli.tls_allowed_edge_sans,
        CW_METAL_TLS_ALLOWED_EDGE_SANS_ENV,
    );
    let tls_peer_role_sans =
        opt_env_string(cli.tls_peer_role_sans, CW_METAL_TLS_PEER_ROLE_SANS_ENV);
    let tls_peer_server_name =
        opt_env_string(cli.tls_peer_server_name, CW_METAL_TLS_PEER_SERVER_NAME_ENV);
    if let Some(ref server_name) = tls_peer_server_name {
        codewire_tls::validate_role_server_dns_name(server_name).with_context(|| {
            format!("invalid {CW_METAL_TLS_PEER_SERVER_NAME_ENV} {server_name:?}")
        })?;
    }
    let (tls_files, mtls_authorizer, peer_tls_config) = match (
        tls_cert_path,
        tls_key_path,
        tls_client_ca_path,
    ) {
        (None, None, None) => (None, None, None),
        (Some(cert), Some(key), client_ca) => {
            let mut files = ServerTlsFiles::new(cert.clone(), key.clone())
                .context("configure cw-metal-worker server TLS")?;
            let (authorizer, peer_tls) = if let Some(ca) = client_ca {
                files = files
                    .with_client_roots(ca.clone())
                    .context("configure cw-metal-worker mTLS client CA")?;
                let auth = MtlsAuthorizer::from_csv_with_all_roles(
                    tls_allowed_control_sans.as_deref(),
                    tls_allowed_peer_sans.as_deref(),
                    tls_peer_role_sans.as_deref(),
                    tls_allowed_edge_sans.as_deref(),
                )
                .context("configure cw-metal-worker mTLS caller SAN authorizer")?;
                let peer_tls = PeerTlsConfig {
                    ca_cert_path: ca,
                    client_cert_path: cert,
                    client_key_path: key,
                    server_dns_name: tls_peer_server_name.clone(),
                };
                (Some(auth), Some(peer_tls))
            } else {
                (None, None)
            };
            files
                .validate()
                .await
                .context("validate cw-metal-worker TLS certificate and key files")?;
            let mtls = authorizer.is_some();
            (Some((files, mtls)), authorizer, peer_tls)
        }
        _ => {
            anyhow::bail!(
                "CW_METAL_TLS_CERT_PATH and CW_METAL_TLS_KEY_PATH must both be set when TLS/mTLS is enabled"
            );
        }
    };
    if tls_files.is_some()
        && migration_advertise_ip.is_loopback()
        && !migration_bind_ip.is_loopback()
    {
        anyhow::bail!(
            "CW_METAL_MIGRATION_ADVERTISE_IP must be set to a routable pod/node IP when TLS is enabled on non-loopback listen address {listen_addr}"
        );
    }

    let tap_node_ip: Ipv4Addr = env_or(None, "CW_METAL_NODE_IP", DEFAULT_NODE_IP, |s| {
        s.parse().map_err(Into::into)
    })?;
    let tap_egress_proxy_ip: Ipv4Addr = env_or(
        None,
        "CW_METAL_EGRESS_PROXY_IP",
        DEFAULT_EGRESS_PROXY_IP,
        |s| s.parse().map_err(Into::into),
    )?;
    let tap_egress_proxy_port: u16 = env_or(
        None,
        "CW_METAL_EGRESS_PROXY_PORT",
        DEFAULT_EGRESS_PROXY_PORT,
        |s| s.parse().map_err(Into::into),
    )?;
    let uid_reuse_cooldown_secs: u64 = env_or(
        None,
        "CW_METAL_UID_REUSE_COOLDOWN_SECS",
        DEFAULT_UID_REUSE_COOLDOWN.as_secs(),
        |s| s.parse().map_err(Into::into),
    )?;
    let cpu_burst_max_vcpus: u32 = env_or(None, "CW_METAL_CPU_BURST_MAX_VCPUS", 0, |s| {
        s.parse().map_err(Into::into)
    })?;
    if cpu_burst_max_vcpus > 0 {
        tracing::warn!(
            configured_cpu_burst_max_vcpus = cpu_burst_max_vcpus,
            "CW_METAL_CPU_BURST_MAX_VCPUS is ignored; enforcing exact requested vCPU shapes"
        );
    }
    let dm_thin_pool = codewire_metal_worker::dm_thin::DmThinPool::from_env()
        .context("configure dm-thin block storage pool")?
        .map(Arc::new);
    let disk_io_limits = codewire_metal_worker::dm_thin::parse_disk_io_limits_from_env()
        .context("configure per-VM disk IO limits")?;
    let net_egress_config =
        codewire_metal_worker::net_egress::parse_network_egress_config_from_env()
            .context("configure per-VM network egress shaping")?;

    let mut tap_config = TapIsolationConfig::for_node(&config.node_name);
    tap_config.node_ip = tap_node_ip;
    tap_config.egress_proxy_ip = tap_egress_proxy_ip;
    tap_config.egress_proxy_port = tap_egress_proxy_port;
    tap_config.gateway_return_ip = Some(tap_egress_proxy_ip);
    tap_config.enforce_kernel_attach = true;
    let tap_ebpf = Arc::new(
        TapIsolationEnforcer::new(tap_config).context("initialize TAP eBPF isolation enforcer")?,
    );

    let startup_scrub_exclusions =
        match codewire_metal_worker::control_manifest::ControlManifestStore::open_existing(
            &config.state_root,
        )
        .context("inspect persisted control manifests before startup scrub")?
        {
            Some(store) => {
                let manifests = store
                    .list_all()
                    .context("load persisted control manifests before startup scrub")?;
                codewire_metal_worker::vmm_teardown::StartupScrubExclusions::from_control_manifests(
                    &manifests,
                    &config.state_root,
                )
            }
            None => codewire_metal_worker::vmm_teardown::StartupScrubExclusions::default(),
        };
    codewire_metal_worker::vmm_teardown::scrub_orphaned_runtime_dirs_excluding(
        &config.state_root,
        &startup_scrub_exclusions,
    )
    .context("scrub orphaned runtime and trash directories on startup")?;

    let holder_socket = opt_env_path(
        cli.holder_socket,
        codewire_metal_worker::holder_client::CW_METAL_HOLDER_SOCKET_ENV,
    );
    let holder_bridge = match holder_socket {
        Some(path) => {
            let bridge = Arc::new(
                codewire_metal_worker::holder_client::HolderBridge::connect(path.clone())
                    .with_context(|| format!("connect cw-metal-holder at {}", path.display()))?,
            );
            tracing::info!(
                holder_socket = %path.display(),
                "connected to cw-metal-holder for zero-disruption VM supervision"
            );
            Some(bridge)
        }
        None => None,
    };

    let net_egress = Arc::new(match holder_bridge.as_ref() {
        Some(holder) => {
            codewire_metal_worker::net_egress::NetworkEgressShaper::new_linux_with_holder(
                net_egress_config,
                Arc::clone(holder),
            )
            .context("initialize per-VM network egress shaper (holder-delegated)")?
        }
        None => {
            codewire_metal_worker::net_egress::NetworkEgressShaper::new_linux(net_egress_config)
                .context("initialize per-VM network egress shaper")?
        }
    });
    tracing::info!(
        rate_mbps = net_egress_config.limits.rate_mbps,
        ceiling_mbps = net_egress_config.limits.ceiling_mbps,
        burst_bytes = net_egress_config.limits.burst_bytes,
        latency_ms = net_egress_config.limits.latency_ms,
        fail_closed = net_egress_config.fail_closed,
        enabled = net_egress_config.enabled,
        holder_delegated = holder_bridge.is_some(),
        "configured per-VM TC network egress bandwidth shaping"
    );

    let mut linux_cgroups =
        LinuxCgroupV2Manager::new(cgroup_root).with_state_root(config.state_root.clone());
    if let Some(holder) = holder_bridge.as_ref() {
        linux_cgroups = linux_cgroups.with_holder(Arc::clone(holder));
    }
    let cgroups = Arc::new(linux_cgroups);
    #[cfg(feature = "hosted-guest")]
    let cgroups_for_hosted: Arc<dyn codewire_metal_worker::cgroup::CgroupManager> =
        Arc::clone(&cgroups) as Arc<dyn codewire_metal_worker::cgroup::CgroupManager>;
    let netns = Arc::new(LinuxNetnsManager::new(netns_dir));
    #[cfg(feature = "hosted-guest")]
    let mut hosted_backend: Option<
        Arc<codewire_metal_worker::hosted_guest::HostedGuestVmmBackend>,
    > = None;
    let mut active_runtime_artifact_sha256: Option<String> = None;
    #[cfg(feature = "hosted-guest")]
    let mut active_image_disk_build_id: Option<String> = None;
    #[cfg(feature = "hosted-guest")]
    let mut hosted_runtime_cache_state: Option<
        Arc<codewire_metal_worker::runtime_cache::HostedRuntimeCacheState>,
    > = None;
    #[cfg(feature = "hosted-guest")]
    let mut staged_workspace_image_cache: Option<
        codewire_metal_worker::workspace_image_cache::WorkspaceImageCache,
    > = None;
    let mut bare_runtime_cache_pin: Option<(
        codewire_metal_worker::runtime_cache::RuntimeArtifactCache,
        codewire_metal_worker::runtime_cache::RuntimeCachePin,
    )> = None;
    let runtime_cache_enabled =
        !codewire_metal_worker::runtime_cache::is_runtime_cache_disabled_from_env();
    let vmm: Arc<dyn codewire_metal_worker::vmm::VmmBackend> = {
        #[cfg(feature = "hosted-guest")]
        {
            if let Some(mut hosted) =
                codewire_metal_worker::hosted_guest::HostedGuestVmmBackend::from_env(
                    config.state_root.clone(),
                )
                .context("initialize hosted-guest VMM backend")?
            {
                active_image_disk_build_id = Some(hosted.image_disk_build_id().to_owned());
                if let Some(holder) = holder_bridge.as_ref() {
                    hosted = hosted.with_holder(Arc::clone(holder));
                    // Always stage the published workspace image disk into
                    // shared hostPath `<state_root>/workspace-image-cache/`
                    // (even against pre-v2 holders without RuntimeCacheExec) so
                    // supervisors spawned inside an un-restarted OnDelete
                    // holder Pod see the rolled-out workspace-disk build ID
                    // instead of the holder's frozen `/image` mount (#8109).
                    let staged_image = hosted
                        .stage_workspace_image_disk()
                        .context("stage published workspace image disk into shared cache")?;
                    tracing::info!(
                        image_disk_id = %staged_image.image_disk_id,
                        build_id = %staged_image.build_id,
                        staged_dir = %staged_image.dir.display(),
                        reused_existing = staged_image.reused_existing,
                        "staged published workspace image disk on shared hostPath XFS"
                    );
                    staged_workspace_image_cache = hosted.workspace_image_cache().cloned();
                    if runtime_cache_enabled
                        && holder.supports_capability(
                            codewire_metal_holder::protocol::HolderCapability::RuntimeCacheExec,
                        )
                    {
                        let state = hosted
                            .stage_into_runtime_cache()
                            .context("stage runtime-cache bundles")?;
                        tracing::info!(
                            guest_runtime_sha256 = %state.guest_runtime_sha256(),
                            worker_binaries_sha256 = %state.worker_binaries_sha256(),
                            "staged content-addressed runtime-cache bundles on hostPath XFS"
                        );
                        active_runtime_artifact_sha256 =
                            Some(state.guest_runtime_sha256().to_owned());
                        hosted_runtime_cache_state = Some(state);
                    }
                    tracing::info!(
                        "cw-metal-worker hosted-guest VMM backend wired to cw-metal-holder"
                    );
                } else {
                    tracing::info!("cw-metal-worker hosted-guest VMM backend enabled");
                }
                let hosted = Arc::new(hosted);
                hosted_backend = Some(Arc::clone(&hosted));
                hosted
            } else if let Some(holder) = holder_bridge.as_ref() {
                let staged_vmm = codewire_metal_worker::runtime_cache::stage_bare_vmm_for_holder(
                    &config.state_root,
                    holder,
                    cloud_hypervisor_binary,
                    runtime_cache_enabled,
                )
                .context("stage cloud-hypervisor into runtime-cache")?;
                bare_runtime_cache_pin = staged_vmm.cache_pin;
                active_runtime_artifact_sha256 = staged_vmm.sha256.clone();
                Arc::new(
                    codewire_metal_worker::holder_client::HolderVmmBackend::new(
                        Arc::clone(holder),
                        staged_vmm.binary_path,
                    )
                    .with_runtime_artifact_sha256(staged_vmm.sha256)
                    .with_disk_io_limits(disk_io_limits),
                )
            } else {
                Arc::new(CloudHypervisorBackend::new(cloud_hypervisor_binary))
            }
        }
        #[cfg(not(feature = "hosted-guest"))]
        {
            if let Some(holder) = holder_bridge.as_ref() {
                let staged_vmm = codewire_metal_worker::runtime_cache::stage_bare_vmm_for_holder(
                    &config.state_root,
                    holder,
                    cloud_hypervisor_binary,
                    runtime_cache_enabled,
                )
                .context("stage cloud-hypervisor into runtime-cache")?;
                bare_runtime_cache_pin = staged_vmm.cache_pin;
                active_runtime_artifact_sha256 = staged_vmm.sha256.clone();
                Arc::new(
                    codewire_metal_worker::holder_client::HolderVmmBackend::new(
                        Arc::clone(holder),
                        staged_vmm.binary_path,
                    )
                    .with_runtime_artifact_sha256(staged_vmm.sha256)
                    .with_disk_io_limits(disk_io_limits),
                )
            } else {
                Arc::new(CloudHypervisorBackend::new(cloud_hypervisor_binary))
            }
        }
    };
    let state_root_for_evictor = config.state_root.clone();
    let snapshot_root_for_evictor = config.snapshot_root.clone();
    let snapshot_root_for_r2_backup = config.snapshot_root.clone();
    let node_name_for_r2_backup = config.node_name.clone();
    let vmm_for_r2_backup = Arc::clone(&vmm);
    let mut manager =
        MetalVmManager::new_with_epoch_verifier(config, cgroups, netns, vmm, epoch_verifier)
            .context("initialize cw-metal-worker VM manager")?
            .with_capability_verifier(capability_verifier)
            .with_memory_headroom_mib(memory_headroom_mib)
            .with_memory_overcommit_ratio(memory_overcommit_ratio)
            .with_cpu_overcommit_ratio(cpu_overcommit_ratio)
            .with_uid_reuse_cooldown(Duration::from_secs(uid_reuse_cooldown_secs))
            .context("configure per-VM UID reuse cooldown")?
            .with_cpu_burst_max_vcpus(cpu_burst_max_vcpus)
            .with_disk_io_limits(disk_io_limits)
            .context("configure per-VM disk IO limits")?
            .with_tap_isolation(Arc::clone(&tap_ebpf))
            .with_net_egress_shaper(Arc::clone(&net_egress))
            .with_peer_auth_token(peer_auth_token.clone())
            .with_migration_tunnel_addrs(migration_bind_ip, migration_advertise_ip)
            .with_migration_tunnel_port_range(migration_port_start, migration_port_end);
    if let Some(pool) = dm_thin_pool.clone() {
        manager = manager.with_dm_thin_pool(pool);
    }
    let r2_auth_configured = uffd_storage.r2_auth_token.is_some();
    let r2_auth_token_for_backup = uffd_storage.r2_auth_token.clone().map(Arc::new);
    if let Some(r2_token) = uffd_storage.r2_auth_token {
        manager = manager.with_r2_auth_token(r2_token);
    }
    let periodic_r2_backup_target =
        codewire_metal_worker::periodic_r2_backup::PeriodicR2BackupTargetConfig::from_env_lookup(
            r2_auth_token_for_backup,
            |key| std::env::var(key).ok(),
        )
        .context("configure periodic incremental R2 backup target")?;
    let periodic_r2_backup_config =
        codewire_metal_worker::periodic_r2_backup::PeriodicR2BackupConfig::from_env_with_r2_configured(
            periodic_r2_backup_target.is_some(),
        );
    if let Some(target) = periodic_r2_backup_target
        && periodic_r2_backup_config.enabled
    {
        let hook = codewire_metal_worker::periodic_r2_backup::Cwds02R2BackupHook::new(
            target,
            vmm_for_r2_backup,
            snapshot_root_for_r2_backup,
            node_name_for_r2_backup,
            periodic_r2_backup_config.min_dirty_bytes,
        )
        .context("initialize periodic incremental CWDS02 R2 backup hook")?;
        manager =
            manager.with_periodic_r2_backup(periodic_r2_backup_config.clone(), Arc::new(hook));
    }
    let nvme_cache_max_bytes = uffd_storage.nvme_cache.as_ref().map(|(_, cap)| *cap);
    let mut monitored_nvme_roots = vec![state_root_for_evictor, snapshot_root_for_evictor];
    let mut nvme_cache_arc: Option<Arc<NvmeChunkCache>> = None;
    if let Some((cache_dir, max_bytes)) = uffd_storage.nvme_cache {
        let cache = NvmeChunkCache::new(cache_dir.clone(), max_bytes).with_context(|| {
            format!(
                "initialize NVMe UFFD chunk cache at {}",
                cache_dir.display()
            )
        })?;
        let cache = Arc::new(cache);
        monitored_nvme_roots.push(cache_dir);
        nvme_cache_arc = Some(Arc::clone(&cache));
        manager = manager.with_nvme_cache(cache);
    }
    let nvme_evictor_config = NvmeEvictorConfig::from_env();
    let nvme_evictor = Arc::new(NvmePressureEvictor::new(
        nvme_evictor_config,
        monitored_nvme_roots,
        manager.nvme_evictor_metrics(),
    ));
    if let Some(cache) = nvme_cache_arc {
        nvme_evictor.register_tier(Arc::new(UffdChunkEvictionTier::new(cache)));
    }
    manager = manager.with_nvme_evictor(Arc::clone(&nvme_evictor));
    if let Some(peer_tls) = peer_tls_config.clone() {
        let mux_client = Arc::new(build_migration_mux_client_pool(
            peer_tls.clone(),
            migration_mux_pool_size,
            migration_mux_server_name.clone(),
        ));
        manager = manager
            .with_peer_tls(peer_tls)
            .with_migration_mux_client(mux_client);
    }
    let migration_mux_server = if migration_mux_enabled {
        let (Some((files, true)), Some(authorizer)) = (&tls_files, &mtls_authorizer) else {
            anyhow::bail!(
                "CW_METAL_MIGRATION_MUX=true requires mTLS (CW_METAL_TLS_CERT_PATH, CW_METAL_TLS_KEY_PATH, CW_METAL_TLS_CLIENT_CA_PATH)"
            );
        };
        let mux_server = Arc::new(
            MigrationMuxServer::bind(
                migration_bind_ip,
                migration_advertise_ip,
                migration_mux_port,
                files.clone(),
                authorizer.clone(),
            )
            .await
            .context("bind multiplexed mTLS HTTP/2 migration listener")?,
        );
        tracing::info!(
            mux_local_addr = %mux_server.local_addr(),
            mux_advertise_addr = %mux_server.advertise_addr(),
            mux_pool_size = migration_mux_pool_size,
            "enabled multiplexed mTLS HTTP/2 migration transport (cwmig-h2:// with cwmig:// dual-accept)"
        );
        manager = manager.with_migration_mux_server(Arc::clone(&mux_server));
        Some(mux_server)
    } else {
        None
    };
    if let Some(api_proxy_cfg) = codewire_metal_worker::api_proxy::MetalApiProxyConfig::from_env()
        .context("configure host-side vsock:7785 sandbox API proxy")?
    {
        manager = manager.with_sandbox_api_proxy(Arc::new(api_proxy_cfg));
    }
    let transport_zone = env_or(
        cli.transport_zone,
        codewire_metal_worker::direct_udp::CW_METAL_TRANSPORT_ZONE_ENV,
        String::new(),
        |s| Ok(s.to_owned()),
    )?;
    if !transport_zone.trim().is_empty() {
        manager = manager.with_transport_zone(Some(transport_zone));
    }
    let direct_udp_cfg =
        codewire_metal_worker::direct_udp::DirectUdpConfig::from_env_lookup(|key| match key {
            codewire_metal_worker::direct_udp::CW_METAL_DIRECT_UDP_ADVERTISE_IP_ENV => cli
                .direct_udp_advertise_ip
                .map(|ip| ip.to_string())
                .or_else(|| std::env::var(key).ok()),
            codewire_metal_worker::direct_udp::CW_METAL_DIRECT_UDP_BIND_IP_ENV => cli
                .direct_udp_bind_ip
                .map(|ip| ip.to_string())
                .or_else(|| std::env::var(key).ok()),
            codewire_metal_worker::direct_udp::CW_METAL_DIRECT_UDP_PORT_START_ENV => cli
                .direct_udp_port_start
                .map(|p| p.to_string())
                .or_else(|| std::env::var(key).ok()),
            codewire_metal_worker::direct_udp::CW_METAL_DIRECT_UDP_PORT_END_ENV => cli
                .direct_udp_port_end
                .map(|p| p.to_string())
                .or_else(|| std::env::var(key).ok()),
            _ => std::env::var(key).ok(),
        })
        .context("configure per-VM direct-UDP listener")?;
    if let Some(direct_udp_cfg) = direct_udp_cfg {
        let pool = codewire_metal_worker::direct_udp::DirectUdpPortPool::new(direct_udp_cfg)
            .context("initialize per-VM direct-UDP port pool")?;
        #[cfg(feature = "hosted-guest")]
        {
            let tailnet_cfg = codewire_metal_worker::direct_udp::MetalTailnetConfig::from_env()
                .context("configure metal host-terminated direct-UDP tailnet")?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "CW_METAL_DIRECT_UDP_ADVERTISE_IP requires CODEWIRE_WORKSPACE_BINDING_URL so direct-UDP ports terminate an authenticated tailnet peer"
                    )
                })?;
            manager = manager.with_direct_udp_tailnet(Arc::new(tailnet_cfg));
        }
        manager = manager.with_direct_udp_pool(pool);
    }
    if let Some(ip) = std::env::var("CW_METAL_WORKER_IP")
        .ok()
        .or_else(|| std::env::var("POD_IP").ok())
        .and_then(|raw| raw.trim().parse::<Ipv4Addr>().ok())
    {
        manager = manager.with_worker_ip(ip);
    }
    let explicit_igvm = std::env::var("CW_METAL_IGVM_PATH")
        .ok()
        .map(|raw| raw.trim().to_owned())
        .filter(|raw| !raw.is_empty())
        .map(PathBuf::from);
    let explicit_igvm_sha256 = std::env::var("CW_METAL_IGVM_SHA256")
        .ok()
        .map(|raw| raw.trim().to_owned())
        .filter(|raw| !raw.is_empty());
    #[cfg(feature = "hosted-guest")]
    let (resolved_igvm, resolved_igvm_sha256) = match explicit_igvm {
        Some(path) => (Some(path), explicit_igvm_sha256),
        None => match hosted_backend
            .as_ref()
            .and_then(|h| h.admitted_igvm_artifact())
        {
            Some(art) => (Some(art.path), explicit_igvm_sha256.or(Some(art.sha256))),
            None => (None, explicit_igvm_sha256),
        },
    };
    #[cfg(not(feature = "hosted-guest"))]
    let (resolved_igvm, resolved_igvm_sha256) = (explicit_igvm, explicit_igvm_sha256);
    if let Some(igvm_path) = resolved_igvm {
        manager = manager.with_igvm_path(igvm_path);
    }
    if let Some(igvm_sha256) = resolved_igvm_sha256 {
        manager = manager.with_igvm_sha256(igvm_sha256);
    }
    #[cfg(feature = "hosted-guest")]
    if let Some(hosted) = hosted_backend.as_ref() {
        let erofs_peer_urls = codewire_metal_worker::erofs_peer::parse_erofs_peer_urls(
            std::env::var(codewire_metal_worker::erofs_peer::CW_METAL_EROFS_PEER_URLS_ENV)
                .ok()
                .as_deref(),
        );
        if !erofs_peer_urls.is_empty() {
            let fetcher = codewire_metal_worker::erofs_peer::PeerErofsFetcher::from_peer_urls(
                &erofs_peer_urls,
                Some(Arc::new(peer_auth_token)),
                peer_tls_config.as_ref(),
            );
            if fetcher.is_enabled() {
                tracing::info!(
                    peer_count = erofs_peer_urls.len(),
                    "configured peer EROFS layer cache fetcher"
                );
                hosted.set_peer_erofs_fetcher(fetcher);
            }
        }
        hosted.set_cgroup_manager(cgroups_for_hosted);
        hosted.set_memory_budget(manager.memory_budget());
        hosted.set_warm_pool_metrics(manager.warm_pool_metrics());
        hosted.set_nvme_evictor(Arc::clone(&nvme_evictor));
        hosted.register_nvme_eviction_tiers(&nvme_evictor);
    }
    if let Some(holder) = holder_bridge.as_ref() {
        manager = manager.with_holder(Arc::clone(holder));
    }
    if let Some(sha) = active_runtime_artifact_sha256 {
        manager = manager.with_runtime_artifact_sha256(sha);
    }
    #[cfg(feature = "hosted-guest")]
    if let Some(build_id) = active_image_disk_build_id.as_ref() {
        manager = manager.with_image_disk_build_id(build_id.clone());
    }
    let manager = Arc::new(manager);
    if let Some(holder) = manager.holder().cloned() {
        let report = manager
            .adopt_from_holder()
            .await
            .context("adopt live VMs from cw-metal-holder before binding control API")?;
        let drained_standbys = manager.drain_unclaimed_adopted_standbys().await;
        tracing::info!(
            adopted_vms = report.adopted_vms.len(),
            adopted_standbys = report.adopted_standbys.len(),
            drained_unclaimed_standbys = drained_standbys,
            draining_mismatched_standbys = report.draining_mismatched_standbys.len(),
            skipped_manifests = report.skipped_manifests.len(),
            orphan_holder_vms = report.orphan_holder_vms.len(),
            "completed cw-metal-holder startup adoption"
        );
        let max_unreferenced = codewire_metal_worker::runtime_cache::max_unreferenced_from_env();
        #[cfg(feature = "hosted-guest")]
        let hosted_cache_ref = hosted_runtime_cache_state.as_deref();
        #[cfg(not(feature = "hosted-guest"))]
        let hosted_cache_ref: Option<
            &codewire_metal_worker::runtime_cache::HostedRuntimeCacheState,
        > = None;
        let bare_cache_ref = bare_runtime_cache_pin.as_ref().map(|(cache, _)| cache);
        let gc_inventory = holder.adopt_inventory_async().await;
        #[cfg(feature = "hosted-guest")]
        if let (Some(ws_cache), Some(active_build)) = (
            staged_workspace_image_cache.as_ref(),
            active_image_disk_build_id.as_deref(),
        ) {
            let ws_max_unreferenced =
                codewire_metal_worker::workspace_image_cache::max_unreferenced_from_env();
            let ws_inventory = match &gc_inventory {
                Ok(inv) => Ok(inv.clone()),
                Err(err) => Err(codewire_metal_worker::error::WorkerError::Vmm(
                    err.to_string(),
                )),
            };
            if let Err(err) =
                codewire_metal_worker::workspace_image_cache::run_startup_workspace_image_cache_gc(
                    ws_inventory,
                    ws_cache,
                    active_build,
                    ws_max_unreferenced,
                )
            {
                tracing::warn!(
                    error = %err,
                    "skipping startup workspace-image-cache GC because live inventory query failed (fail-closed)"
                );
            }
        }
        if let Err(err) = codewire_metal_worker::runtime_cache::run_startup_runtime_cache_gc(
            gc_inventory,
            manager.control_manifests(),
            hosted_cache_ref,
            bare_cache_ref,
            max_unreferenced,
        ) {
            tracing::warn!(
                error = %err,
                "skipping startup runtime-cache GC because live inventory or manifest query failed (fail-closed)"
            );
        }
    }
    let _retain_bare_runtime_cache_pin = bare_runtime_cache_pin;
    // Start warm-pool refill strictly AFTER holder startup adoption & standby
    // drain so adopted claimed-standby UIDs are reserved in `warm_pool.uid_pool`
    // and unclaimed old standbys are torn down before new standbys spawn.
    #[cfg(feature = "hosted-guest")]
    if let Some(hosted) = hosted_backend.as_ref() {
        hosted.start_warm_pool();
    }
    {
        let periodic_evictor = Arc::clone(&nvme_evictor);
        let periodic_manager = Arc::clone(&manager);
        let poll_interval = periodic_evictor.config().poll_interval;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_pressured = false;
            loop {
                interval.tick().await;
                let report = periodic_evictor
                    .check_and_evict_if_pressured_async("periodic")
                    .await;
                if report.admission_denied != last_pressured || report.triggered {
                    last_pressured = report.admission_denied;
                    periodic_manager.notify_capacity_changed();
                }
            }
        });
    }
    {
        let telemetry_manager = Arc::clone(&manager);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(
                codewire_metal_worker::telemetry::DEFAULT_TELEMETRY_POLL_INTERVAL,
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let _ = telemetry_manager.poll_telemetry_once().await;
            }
        });
    }
    if balloon_reclaimer_config.enabled {
        let balloon_manager = Arc::clone(&manager);
        let balloon_cfg = balloon_reclaimer_config.clone();
        tracing::info!(
            trigger_rss_percent = balloon_cfg.trigger_rss_percent,
            release_rss_percent = balloon_cfg.release_rss_percent,
            poll_interval_secs = balloon_cfg.poll_interval.as_secs(),
            "starting closed-loop virtio-balloon memory reclaimer"
        );
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(balloon_cfg.poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let _ = balloon_manager.reclaim_balloon_once(&balloon_cfg).await;
            }
        });
    }
    let periodic_fstrim_config =
        codewire_metal_worker::periodic_fstrim::PeriodicFstrimConfig::from_env();
    if periodic_fstrim_config.enabled {
        let fstrim_manager = Arc::clone(&manager);
        let fstrim_cfg = periodic_fstrim_config.clone();
        tracing::info!(
            poll_interval_secs = fstrim_cfg.poll_interval.as_secs(),
            per_vm_cooldown_secs = fstrim_cfg.per_vm_cooldown.as_secs(),
            min_vm_age_secs = fstrim_cfg.min_vm_age.as_secs(),
            budget_ms = fstrim_cfg.budget.as_millis(),
            max_vms_per_tick = fstrim_cfg.max_vms_per_tick,
            "starting periodic low-impact idle guest fstrim scheduler"
        );
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(fstrim_cfg.poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let _ = fstrim_manager.run_periodic_fstrim_once(&fstrim_cfg).await;
            }
        });
    }
    #[cfg(target_os = "linux")]
    {
        let ringbuf_enforcer = Arc::clone(&tap_ebpf);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                let _ = ringbuf_enforcer.drain_kernel_ringbuf();
            }
        });
    }
    let capacity = manager.capacity_async().await;
    tracing::info!(
        node = %capacity.node_name,
        max_vms = capacity.max_vms,
        total_vcpus = capacity.total_vcpus,
        schedulable_vcpus = capacity.effective_schedulable_vcpus(false, false),
        cpu_overcommit_ratio = cpu_overcommit_ratio.as_f64(),
        memory_overcommit_ratio = memory_overcommit_ratio.as_f64(),
        total_memory_mib = capacity.total_memory_mib,
        used_memory_mib = capacity.used_memory_mib,
        pagemap_verified = capacity.pagemap_verified,
        inline_async_access = capacity.inline_async_access,
        shared_memory_disabled = capacity.shared_memory_disabled,
        listen_addr = %listen_addr,
        metrics_addr = %metrics_addr,
        tls_enabled = tls_files.is_some(),
        mtls_enabled = tls_files.as_ref().is_some_and(|(_, mtls)| *mtls),
        migration_advertise_ip = %migration_advertise_ip,
        migration_port_start,
        migration_port_end,
        dm_thin_enabled = dm_thin_pool.is_some(),
        r2_auth_configured,
        periodic_r2_backup_enabled = manager.periodic_r2_backup_config().enabled,
        periodic_r2_backup_interval_secs = manager.periodic_r2_backup_config().interval.as_secs(),
        nvme_cache_enabled = nvme_cache_max_bytes.is_some(),
        nvme_cache_max_bytes = nvme_cache_max_bytes.unwrap_or(0),
        disk_max_bw_mib_per_sec = disk_io_limits.max_bw_bytes_per_sec / (1024 * 1024),
        disk_max_iops = disk_io_limits.max_iops,
        "cw-metal-worker ready"
    );

    let state = ServerState {
        manager,
        auth_token: Arc::new(auth_token),
    };
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    let metrics_listener = tokio::net::TcpListener::bind(metrics_addr)
        .await
        .with_context(|| format!("bind metrics {metrics_addr}"))?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let shutdown_manager = Arc::clone(&state.manager);
    let shutdown_mux_server = migration_mux_server;
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_manager.signal_shutdown();
        if let Some(mux_server) = shutdown_mux_server {
            mux_server.shutdown();
        }
        let _ = shutdown_tx.send(true);
    });
    let _periodic_r2_backup_handle =
        codewire_metal_worker::periodic_r2_backup::spawn_periodic_r2_backup_loop(
            Arc::clone(&state.manager),
            shutdown_rx.clone(),
        );
    if state.manager.overlay_dataplane().is_some()
        && let Some(valkey_endpoint) =
            codewire_metal_worker::overlay_pubsub::OverlayPubSubEndpoint::from_env()
    {
        let fallback = codewire_metal_worker::overlay_pubsub::OverlayPullFallback::from_env()
            .map(|fb| fb.with_tls(peer_tls_config.clone()));
        tracing::info!(
            host = %valkey_endpoint.host,
            port = valkey_endpoint.port,
            channel = codewire_metal_worker::overlay_pubsub::OVERLAY_PUBSUB_CHANNEL,
            fallback_configured = fallback.is_some(),
            "starting Valkey overlay route pub/sub subscriber"
        );
        codewire_metal_worker::overlay_pubsub::spawn_overlay_pubsub_subscriber_with_fallback(
            valkey_endpoint,
            Arc::clone(&state.manager),
            fallback,
            shutdown_rx.clone(),
        );
    }
    let mut metrics_shutdown = shutdown_rx.clone();
    let metrics_state = state.clone();
    let metrics_fut = async move {
        axum::serve(metrics_listener, build_metrics_router(metrics_state))
            .with_graceful_shutdown(async move {
                // Watch channel closes only if the shutdown sender was dropped.
                let _ = metrics_shutdown.wait_for(|v| *v).await;
            })
            .await
            .context("serve cw-metal-worker Prometheus metrics")
    };

    let detach_manager = Arc::clone(&state.manager);
    let mut control_shutdown = shutdown_rx;
    let control_fut = async move {
        let shutdown = async move {
            // Watch channel closes only if the shutdown sender was dropped.
            let _ = control_shutdown.wait_for(|v| *v).await;
        };
        match (tls_files, mtls_authorizer) {
            (Some((files, true)), Some(authorizer)) => {
                let tls_listener = PeerTlsListener::new(listener, files)
                    .context("initialize mTLS control API listener")?;
                let auth_listener = AuthorizedPeerTlsListener {
                    inner: NoDelayTlsListener(tls_listener),
                    authorizer: Arc::new(authorizer.clone()),
                };
                serve_control_listener(
                    auth_listener,
                    build_mtls_router(state, authorizer),
                    shutdown,
                )
                .await
                .context("serve cw-metal-worker mTLS control API")
            }
            (Some((files, false)), _) => {
                let tls_listener = TlsListener::new(listener, files)
                    .context("initialize TLS control API listener")?;
                serve_control_listener(
                    NoDelayTlsListener(tls_listener),
                    build_router(state),
                    shutdown,
                )
                .await
                .context("serve cw-metal-worker TLS control API")
            }
            (None, _) => {
                serve_control_listener(NoDelayTcpListener(listener), build_router(state), shutdown)
                    .await
                    .context("serve cw-metal-worker control API")
            }
            (Some((_, true)), None) => {
                anyhow::bail!("mTLS enabled without caller SAN authorizer")
            }
        }
    };

    let serve_result = tokio::try_join!(control_fut, metrics_fut).map(|_| ());
    let flushed_manifests = detach_manager.graceful_detach_from_holder();
    tracing::info!(
        flushed_manifests,
        holder_enabled = detach_manager.holder().is_some(),
        "graceful cw-metal-worker detach complete"
    );
    #[cfg(feature = "hosted-guest")]
    if let Some(hosted) = hosted_backend.as_ref() {
        hosted.shutdown_warm_pull_vm().await;
    }
    serve_result
}

struct AuthorizedPeerTlsListener {
    inner: NoDelayTlsListener<PeerTlsListener>,
    authorizer: Arc<MtlsAuthorizer>,
}

impl axum::serve::Listener for AuthorizedPeerTlsListener {
    type Io = <NoDelayTlsListener<PeerTlsListener> as axum::serve::Listener>::Io;
    type Addr = AuthorizedMtlsPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, peer) =
            <NoDelayTlsListener<PeerTlsListener> as axum::serve::Listener>::accept(&mut self.inner)
                .await;
        let authorized = self.authorizer.authorize_peer_once(peer);
        (stream, authorized)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner
            .local_addr()
            .map(|peer| self.authorizer.authorize_peer_once(peer))
    }
}

struct NoDelayTcpListener(tokio::net::TcpListener);

impl axum::serve::Listener for NoDelayTcpListener {
    type Io = tokio::net::TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) =
            <tokio::net::TcpListener as axum::serve::Listener>::accept(&mut self.0).await;
        // Best-effort latency optimization; failure only keeps kernel default pacing.
        let _ = stream.set_nodelay(true);
        (stream, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// Ensures `TCP_NODELAY` is enabled on every TLS/mTLS connection accepted by
/// `PeerTlsListener` or `TlsListener` so interactive H2 tunnel frames never
/// wait on Nagle/delayed-ACK interactions.
struct NoDelayTlsListener<L>(L);

impl axum::serve::Listener for NoDelayTlsListener<PeerTlsListener> {
    type Io = <PeerTlsListener as axum::serve::Listener>::Io;
    type Addr = <PeerTlsListener as axum::serve::Listener>::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = self.0.accept().await;
        // Best-effort latency optimization; failure only keeps kernel default pacing.
        let _ = stream.get_ref().0.set_nodelay(true);
        (stream, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

impl axum::serve::Listener for NoDelayTlsListener<TlsListener> {
    type Io = <TlsListener as axum::serve::Listener>::Io;
    type Addr = <TlsListener as axum::serve::Listener>::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = self.0.accept().await;
        // Best-effort latency optimization; failure only keeps kernel default pacing.
        let _ = stream.get_ref().0.set_nodelay(true);
        (stream, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

// Match the 16 MiB / 32 MiB HTTP/2 receive windows on `codewire-server-core`
// and `MetalDriver` so multiplexed H2 vsock tunnels (`POST /v1/vms/{id}/tunnel/{target}`)
// do not stall on hyper's default 64 KiB stream window during `cw cp` uploads (#8109).
const CONTROL_HTTP2_INITIAL_STREAM_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
const CONTROL_HTTP2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
const CONTROL_HTTP2_MAX_FRAME_SIZE_BYTES: u32 = 256 * 1024;
const CONTROL_HTTP2_MAX_SEND_BUF_SIZE_BYTES: usize = 4 * 1024 * 1024;

async fn serve_control_listener<L, S>(
    mut listener: L,
    app: axum::Router,
    shutdown: S,
) -> anyhow::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: Clone + std::fmt::Debug + Send + Sync + 'static,
    S: std::future::Future<Output = ()> + Send,
{
    use hyper::service::Service as _;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::server::graceful::GracefulShutdown;
    use hyper_util::service::TowerToHyperService;

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http2()
        .initial_stream_window_size(CONTROL_HTTP2_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(CONTROL_HTTP2_INITIAL_CONNECTION_WINDOW_BYTES)
        .max_frame_size(CONTROL_HTTP2_MAX_FRAME_SIZE_BYTES)
        .max_send_buf_size(CONTROL_HTTP2_MAX_SEND_BUF_SIZE_BYTES);

    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            (stream, peer_addr) = listener.accept() => {
                let app = app.clone();
                let connect_peer = peer_addr.clone();
                let service = hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                    request.extensions_mut().insert(axum::extract::ConnectInfo(connect_peer.clone()));
                    let svc = TowerToHyperService::new(app.clone());
                    svc.call(request)
                });
                let connection = builder
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .into_owned();
                let watched = graceful.watcher().watch(connection);
                tokio::spawn(async move {
                    if let Err(err) = watched.await {
                        tracing::debug!(error = ?err, ?peer_addr, "control API connection ended");
                    }
                });
            }
            () = &mut shutdown => break,
        }
    }

    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(5), graceful.shutdown()).await;
    Ok(())
}

fn build_migration_mux_client_pool(
    peer_tls: PeerTlsConfig,
    pool_size: usize,
    mux_server_name_override: Option<String>,
) -> MigrationMuxClientPool {
    let server_name = mux_server_name_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| peer_tls.server_dns_name.clone());
    MigrationMuxClientPool::new(peer_tls, pool_size).with_server_name(server_name)
}

fn opt_env_path(cli_value: Option<PathBuf>, env_key: &str) -> Option<PathBuf> {
    if cli_value.is_some() {
        return cli_value;
    }
    std::env::var(env_key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn opt_env_string(cli_value: Option<String>, env_key: &str) -> Option<String> {
    if cli_value.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return cli_value;
    }
    std::env::var(env_key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

struct UffdStorageConfig {
    r2_auth_token: Option<String>,
    nvme_cache: Option<(PathBuf, u64)>,
}

fn resolve_uffd_storage_config<F>(
    cli_r2_auth_token: Option<String>,
    cli_nvme_cache_dir: Option<PathBuf>,
    cli_nvme_cache_max_bytes: Option<u64>,
    get_env: F,
) -> anyhow::Result<UffdStorageConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let r2_auth_token = cli_r2_auth_token
        .or_else(|| get_env(CW_METAL_R2_AUTH_TOKEN_ENV))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref token) = r2_auth_token {
        anyhow::ensure!(
            !token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
            "{CW_METAL_R2_AUTH_TOKEN_ENV} contains disallowed control characters"
        );
    }

    let nvme_cache_max_bytes = match cli_nvme_cache_max_bytes {
        Some(v) => Some(v),
        None => match get_env(CW_METAL_NVME_CACHE_MAX_BYTES_ENV) {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed: u64 = raw
                    .trim()
                    .parse()
                    .with_context(|| format!("parse {CW_METAL_NVME_CACHE_MAX_BYTES_ENV}"))?;
                Some(parsed)
            }
            _ => None,
        },
    };
    if nvme_cache_max_bytes == Some(0) {
        anyhow::bail!("{CW_METAL_NVME_CACHE_MAX_BYTES_ENV} must be greater than zero");
    }

    let nvme_cache_dir = cli_nvme_cache_dir
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| {
            get_env(CW_METAL_NVME_CACHE_DIR_ENV)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });
    let nvme_cache = nvme_cache_dir.map(|dir| {
        let max_bytes = nvme_cache_max_bytes.unwrap_or(DEFAULT_NVME_CACHE_MAX_BYTES);
        (dir, max_bytes)
    });

    Ok(UffdStorageConfig {
        r2_auth_token,
        nvme_cache,
    })
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            // Ctrl-C listener returns Err only if signal handler registration fails.
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sigterm) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sigterm.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        // Ctrl-C listener returns Err only if signal handler registration fails.
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// When `cw-metal-worker` runs as container PID 1, reparented orphan
/// grandchildren (`cloud-hypervisor`, `cw` network-worker) are never waited on
/// by `tokio::process::Child` (which only reaps direct `cw-metal-worker`
/// supervisor children). Periodically reap only reparented non-supervisor
/// zombies (`ppid == 1`, `state == 'Z'`, `comm != "cw-metal-worker"`) so
/// `pid_max` is never exhausted under sustained soak (#8109).
#[cfg(target_os = "linux")]
fn spawn_pid1_orphan_zombie_reaper() {
    if std::process::id() != 1 {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let _ = tokio::task::spawn_blocking(reap_reparented_orphan_zombies).await;
        }
    });
}

#[cfg(target_os = "linux")]
fn reap_reparented_orphan_zombies() {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if let Some(pid) = parse_proc_stat_reparented_zombie(&stat) {
            let mut status: libc::c_int = 0;
            // SAFETY: `waitpid` with `WNOHANG` on a specific zombie child PID
            // is memory-safe and non-blocking; `status` is a valid stack pointer.
            unsafe {
                libc::waitpid(pid, &mut status, libc::WNOHANG);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_reparented_zombie(stat: &str) -> Option<libc::pid_t> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: libc::pid_t = stat[..open].trim().parse().ok()?;
    let comm = &stat[open + 1..close];
    // Never reap direct `cw-metal-worker` supervisor children managed by
    // `tokio::process::Child`.
    if pid <= 1 || comm == "cw-metal-worker" {
        return None;
    }
    let mut rest = stat[close + 1..].split_whitespace();
    let state = rest.next()?;
    let ppid: libc::pid_t = rest.next()?.parse().ok()?;
    if state == "Z" && ppid == 1 {
        Some(pid)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser as _;

    use super::{
        CW_METAL_NVME_CACHE_DIR_ENV, CW_METAL_NVME_CACHE_MAX_BYTES_ENV, CW_METAL_R2_AUTH_TOKEN_ENV,
        Cli, DEFAULT_NVME_CACHE_MAX_BYTES, PeerTlsConfig, build_migration_mux_client_pool,
        resolve_uffd_storage_config,
    };

    #[test]
    fn migration_mux_client_pool_preserves_peer_tls_server_name_when_mux_override_unset() {
        let peer_tls = PeerTlsConfig {
            ca_cert_path: PathBuf::from("/etc/cw/ca.pem"),
            client_cert_path: PathBuf::from("/etc/cw/client.pem"),
            client_key_path: PathBuf::from("/etc/cw/client.key"),
            server_dns_name: Some("cw-metal-worker.codewire.internal".into()),
        };

        let pool = build_migration_mux_client_pool(peer_tls.clone(), 4, None);
        assert_eq!(
            pool.server_name(),
            Some("cw-metal-worker.codewire.internal")
        );

        let blank_override =
            build_migration_mux_client_pool(peer_tls.clone(), 4, Some("   ".into()));
        assert_eq!(
            blank_override.server_name(),
            Some("cw-metal-worker.codewire.internal")
        );

        let explicit_override = build_migration_mux_client_pool(
            peer_tls,
            4,
            Some("cw-migration-mux.codewire.internal".into()),
        );
        assert_eq!(
            explicit_override.server_name(),
            Some("cw-migration-mux.codewire.internal")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reaps_only_reparented_non_supervisor_zombies() {
        use super::parse_proc_stat_reparented_zombie;

        assert_eq!(
            parse_proc_stat_reparented_zombie("4242 (cloud-hyperviso) Z 1 42 42 0 -1"),
            Some(4242)
        );
        assert_eq!(
            parse_proc_stat_reparented_zombie("4243 (cw) Z 1 42 42 0 -1"),
            Some(4243)
        );
        assert_eq!(
            parse_proc_stat_reparented_zombie("4244 (cw-metal-worker) Z 1 42 42 0 -1"),
            None
        );
        assert_eq!(
            parse_proc_stat_reparented_zombie("4245 (cloud-hyperviso) S 1 42 42 0 -1"),
            None
        );
        assert_eq!(
            parse_proc_stat_reparented_zombie("4246 (cloud-hyperviso) Z 99 42 42 0 -1"),
            None
        );
    }

    #[test]
    fn uffd_storage_config_defaults_to_disabled_when_unset() {
        let cfg = resolve_uffd_storage_config(None, None, None, |_| None).expect("default config");
        assert!(cfg.r2_auth_token.is_none());
        assert!(cfg.nvme_cache.is_none());
    }

    #[test]
    fn uffd_storage_config_parses_env_vars_and_default_cap() {
        let cfg = resolve_uffd_storage_config(None, None, None, |key| match key {
            CW_METAL_R2_AUTH_TOKEN_ENV => Some("  r2-token-123  ".into()),
            CW_METAL_NVME_CACHE_DIR_ENV => Some(" /var/cache/cw-nvme ".into()),
            _ => None,
        })
        .expect("parse env config");
        assert_eq!(cfg.r2_auth_token.as_deref(), Some("r2-token-123"));
        assert_eq!(
            cfg.nvme_cache,
            Some((
                PathBuf::from("/var/cache/cw-nvme"),
                DEFAULT_NVME_CACHE_MAX_BYTES
            ))
        );

        let bounded = resolve_uffd_storage_config(None, None, None, |key| match key {
            CW_METAL_NVME_CACHE_DIR_ENV => Some("/var/cache/cw-nvme".into()),
            CW_METAL_NVME_CACHE_MAX_BYTES_ENV => Some("2147483648".into()),
            _ => None,
        })
        .expect("parse bounded env config");
        assert_eq!(
            bounded.nvme_cache,
            Some((PathBuf::from("/var/cache/cw-nvme"), 2_147_483_648))
        );
    }

    #[test]
    fn uffd_storage_config_cli_overrides_env_and_fails_closed_on_invalid_values() {
        let cfg = resolve_uffd_storage_config(
            Some("cli-r2-token".into()),
            Some(PathBuf::from("/mnt/nvme/cache")),
            Some(4096),
            |key| match key {
                CW_METAL_R2_AUTH_TOKEN_ENV => Some("env-r2-token".into()),
                CW_METAL_NVME_CACHE_DIR_ENV => Some("/var/cache/other".into()),
                CW_METAL_NVME_CACHE_MAX_BYTES_ENV => Some("8192".into()),
                _ => None,
            },
        )
        .expect("cli overrides env");
        assert_eq!(cfg.r2_auth_token.as_deref(), Some("cli-r2-token"));
        assert_eq!(
            cfg.nvme_cache,
            Some((PathBuf::from("/mnt/nvme/cache"), 4096))
        );

        let zero_err = resolve_uffd_storage_config(None, None, None, |key| match key {
            CW_METAL_NVME_CACHE_DIR_ENV => Some("/var/cache/cw-nvme".into()),
            CW_METAL_NVME_CACHE_MAX_BYTES_ENV => Some("0".into()),
            _ => None,
        })
        .err()
        .expect("zero max bytes must fail closed");
        assert!(
            zero_err
                .to_string()
                .contains(CW_METAL_NVME_CACHE_MAX_BYTES_ENV)
        );

        let bad_int = resolve_uffd_storage_config(None, None, None, |key| match key {
            CW_METAL_NVME_CACHE_MAX_BYTES_ENV => Some("not-a-number".into()),
            _ => None,
        })
        .err()
        .expect("non-integer max bytes must fail closed");
        assert!(
            bad_int
                .to_string()
                .contains(CW_METAL_NVME_CACHE_MAX_BYTES_ENV)
        );

        let bad_token = resolve_uffd_storage_config(None, None, None, |key| match key {
            CW_METAL_R2_AUTH_TOKEN_ENV => Some("bad\ntoken".into()),
            _ => None,
        })
        .err()
        .expect("control chars in r2 auth token must fail closed");
        assert!(bad_token.to_string().contains(CW_METAL_R2_AUTH_TOKEN_ENV));
    }

    #[tokio::test]
    async fn no_delay_tls_listener_sets_tcp_nodelay_on_accepted_mtls_connections() {
        use std::time::Duration;

        use axum::serve::Listener as _;
        use codewire_tls::PeerTlsListener;
        use codewire_tls::test_support::SyntheticPki;

        use super::NoDelayTlsListener;

        let pki = SyntheticPki::new("localhost");
        let (client_cert, client_key) = pki.client_identity("codewire-orchestration");
        let server_files = pki
            .files
            .clone()
            .with_client_roots(pki.roots.clone())
            .expect("attach client roots");
        server_files.validate().await.expect("validate server TLS");

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = tcp.local_addr().expect("local_addr").port();
        let peer_listener = PeerTlsListener::new(tcp, server_files).expect("PeerTlsListener");
        let mut listener = NoDelayTlsListener(peer_listener);

        let mut combined = std::fs::read(&client_cert).expect("read cert");
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&std::fs::read(&client_key).expect("read key"));
        let ca_pem = std::fs::read(&pki.roots).expect("read ca");
        let client = reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).expect("ca cert"))
            .identity(reqwest::Identity::from_pem(&combined).expect("client identity"))
            .build()
            .expect("reqwest client");

        let connect_task = tokio::spawn(async move {
            let _ = client
                .get(format!("https://localhost:{port}/"))
                .send()
                .await;
        });

        let (stream, _peer) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("accept timeout");
        assert!(
            stream.get_ref().0.nodelay().expect("query TCP_NODELAY"),
            "NoDelayTlsListener must enable TCP_NODELAY on accepted mTLS sockets"
        );
        connect_task.abort();
    }

    #[test]
    fn cli_debug_redacts_r2_auth_token() {
        let cli = Cli::try_parse_from([
            "cw-metal-worker",
            "--r2-auth-token",
            "super-secret-r2-token",
            "--nvme-cache-dir",
            "/var/cache/nvme",
            "--nvme-cache-max-bytes",
            "1048576",
        ])
        .expect("parse cli");
        let rendered = format!("{cli:?}");
        assert!(
            !rendered.contains("super-secret-r2-token"),
            "Debug output must redact r2_auth_token: {rendered}"
        );
        assert!(rendered.contains("r2_auth_token: Some(\"[REDACTED]\")"));
    }

    #[cfg(feature = "hosted-guest")]
    #[test]
    fn supervisor_runtime_detaches_without_blocking_on_open_stdin_reader() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();
        let out = super::run_supervisor_runtime_and_detach(async move {
            // Simulate `tokio::io::stdin()`'s blocking reader thread that stays
            // blocked until the parent closes the pipe or sends SIGKILL.
            let _stdin_reader = tokio::task::spawn_blocking(move || {
                let _ = rx.recv();
            });
            tokio::task::yield_now().await;
            42_u32
        })
        .expect("run supervisor runtime");
        let elapsed = started.elapsed();
        assert_eq!(out, 42);
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "supervisor runtime must detach immediately after block_on instead of blocking on spawn_blocking stdin reader (elapsed={elapsed:?})"
        );
        drop(tx);
    }
}
