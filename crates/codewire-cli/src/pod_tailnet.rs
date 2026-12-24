//! Host-terminated workspace tailnet for `standard` sandbox Pods.
//!
//! `cw __pod-runtime` runs outside the guest VM in the Pod's non-root container
//! and exclusively holds Pod `0.0.0.0:31000` for the Pod's entire lifetime.
//! Once the Pod is bound, this module joins the environment's tailnet on that
//! pre-bound UDP socket, keeps WireGuard and disco private keys strictly in
//! host memory, silently drops unauthenticated UDP packets, and splices
//! authenticated tailnet TCP `:22` connections into the guest's SSH ingress
//! hybrid vsock port (`7782` -> guest `127.0.0.1:2222`), waking a suspended VM
//! first.

use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use codewire_daemon::access::WorkspaceAccessGrant;
use codewire_daemon::app_ports::AppPorts;
use codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT;
use codewire_local_vmm::pod_runtime::{
    HostTailnetContext, HostTailnetFuture, HostTailnetLauncher, WakeVmFn, connect_guest_ssh,
};
use codewire_tailnet::netstack::TcpStream as TailnetStream;
use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_INGRESS_IDLE, HOSTED_INGRESS_MAX_JOINS, join_until_idle_waking,
};
use codewire_workspace_access::daemon_access::AccessControlPlane;
use codewire_workspace_access::daemon_tailnet::{
    self, AccessGrants, DaemonTailnetConfig, PublicCoordinator, TailnetSshServer,
};
use tokio::sync::{Semaphore, watch};
use uuid::Uuid;

use crate::hosted_binding::{AttemptError, BindTiming, BindingClient, BindingRoots};

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const WORKSPACE_BINDING_URL_ENV: &str = "CODEWIRE_WORKSPACE_BINDING_URL";
const POD_UID_ENV: &str = "CODEWIRE_POD_UID";
const BIND_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const BIND_MAX_BACKOFF: Duration = Duration::from_secs(2);
/// After a guest-bind or published-port notification, keep checking
/// `BindWorkspace` for up to this window so the guest daemon has time to finish
/// its own bind and `RecordHostKey` before returning to idle wait if the Pod is
/// still unbound.
const BIND_BURST_WINDOW: Duration = Duration::from_secs(30);

/// Runs `cw __pod-runtime` with host-terminated direct-UDP tailnet enabled on
/// `standard` Pods, or disabled (`None`) when `CODEWIRE_VM_CONFIDENTIAL` is set
/// so WireGuard terminates strictly inside the AMD SEV-SNP guest (`For #76`).
pub(crate) async fn run_pod_runtime() -> anyhow::Result<()> {
    // Emit host-side tailnet, vsock, and API-proxy warnings/errors to stderr
    // so Pod logs surface failures instead of silently dropping tracing events.
    let _ = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .try_init();
    let confidential =
        codewire_local_vmm::pod_runtime::confidential::PodConfidentialSettings::from_environment(
            |name| std::env::var(name).ok(),
        )
        .context("parse confidential Pod runtime settings")?;
    let launcher: Option<Arc<dyn HostTailnetLauncher>> = match confidential {
        Some(_) => None,
        None => Some(Arc::new(PodTailnetLauncher)),
    };
    codewire_local_vmm::pod_runtime::run_pod_runtime_with_tailnet(launcher)
        .await
        .context("run the sandbox Pod's VM")
}

struct PodTailnetLauncher;

impl HostTailnetLauncher for PodTailnetLauncher {
    fn launch(&self, context: HostTailnetContext) -> HostTailnetFuture {
        Box::pin(async move {
            if let Err(error) = run_host_tailnet(context).await {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "pod-runtime host tailnet exited with error"
                );
            }
        })
    }
}

/// Dials the guest's SSH ingress stream for one authenticated tailnet TCP `:22`
/// connection. Abstracted so unit tests can verify wake + bidirectional splice
/// without a live Cloud Hypervisor process.
#[async_trait]
trait GuestSshDialer: Send + Sync + 'static {
    async fn connect(&self) -> io::Result<(tokio::net::UnixStream, u64)>;

    /// Wakes a suspended VM before forwarding inbound bytes over an already-open
    /// spliced SSH stream opened at `opened_epoch`.
    async fn wake(&self, opened_epoch: u64) -> io::Result<()>;
}

struct VsocksGuestSshDialer {
    vsock_socket: PathBuf,
    wake_vm: WakeVmFn,
}

#[async_trait]
impl GuestSshDialer for VsocksGuestSshDialer {
    async fn connect(&self) -> io::Result<(tokio::net::UnixStream, u64)> {
        connect_guest_ssh(&self.vsock_socket, &self.wake_vm).await
    }

    async fn wake(&self, opened_epoch: u64) -> io::Result<()> {
        (self.wake_vm)(Some(opened_epoch))
            .await
            .map(|_| ())
            .map_err(|error| io::Error::other(format!("wake VM for tailnet SSH: {error}")))
    }
}

/// Splices each authenticated tailnet TCP `:22` connection into the guest VM's
/// SSH ingress vsock port, bounded to [`HOSTED_INGRESS_MAX_JOINS`] concurrent
/// connections and closed on idle or VM shutdown.
struct PodTailnetSshSplice {
    dialer: Arc<dyn GuestSshDialer>,
    joins: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
}

impl PodTailnetSshSplice {
    fn for_vsock(
        vsock_socket: PathBuf,
        wake_vm: WakeVmFn,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self::with_dialer(
            Arc::new(VsocksGuestSshDialer {
                vsock_socket,
                wake_vm,
            }),
            shutdown,
        )
    }

    fn with_dialer(dialer: Arc<dyn GuestSshDialer>, shutdown: watch::Receiver<bool>) -> Self {
        Self {
            dialer,
            joins: Arc::new(Semaphore::new(HOSTED_INGRESS_MAX_JOINS)),
            shutdown,
        }
    }
}

#[async_trait]
impl TailnetSshServer for PodTailnetSshSplice {
    async fn serve(&self, stream: TailnetStream) {
        // Over the cap the connection is refused, never queued.
        let Ok(_permit) = Arc::clone(&self.joins).try_acquire_owned() else {
            return;
        };
        let mut shutdown = self.shutdown.clone();
        let (guest, opened_epoch) = tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => return,
            connected = self.dialer.connect() => match connected {
                Ok(connected) => connected,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "pod-runtime tailnet could not reach guest SSH ingress"
                    );
                    return;
                }
            }
        };
        tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => {}
            _ = join_until_idle_waking(stream, guest, HOSTED_INGRESS_IDLE, || {
                let dialer = Arc::clone(&self.dialer);
                async move { dialer.wake(opened_epoch).await }
            }) => {}
        }
    }
}

/// Plain IPv4 TCP dial for `pod-runtime`: the Pod network namespace has only
/// `eth0` and `lo` (no `cwegress0` TUN) and runs unprivileged without
/// `CAP_NET_RAW`, so `SO_BINDTODEVICE` is neither needed nor permitted.
fn direct_ipv4_dial() -> codewire_tls::PeerDial {
    Arc::new(|peer| {
        Box::pin(async move {
            match peer {
                SocketAddr::V4(peer) => tokio::net::TcpStream::connect(peer).await,
                SocketAddr::V6(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "pod-runtime platform connections use IPv4 only",
                )),
            }
        })
    })
}

async fn run_host_tailnet(context: HostTailnetContext) -> anyhow::Result<()> {
    let Ok(binding_url) = std::env::var(WORKSPACE_BINDING_URL_ENV) else {
        tracing::debug!("pod-runtime host tailnet inactive: binding URL unset");
        return Ok(());
    };
    let Ok(pod_uid) = std::env::var(POD_UID_ENV) else {
        tracing::debug!("pod-runtime host tailnet inactive: Pod UID unset");
        return Ok(());
    };
    if binding_url.trim().is_empty() || pod_uid.trim().is_empty() {
        return Ok(());
    }

    let broker = codewire_daemon::BrokerPlatform::from_env()
        .context("parse broker platform addresses for pod-runtime tailnet")?;
    let derp_extra_roots = crate::hosted_egress::derp_extra_roots(
        broker.is_some(),
        false,
        &context.hosted_paths.coordinator_extra_roots,
        "ca.crt",
    )
    .context("read deployment extra roots for pod-runtime DERP relay")?;
    let platform =
        broker.as_ref().map(
            |broker| codewire_workspace_access::platform::DaemonPlatform {
                coordinator: broker.coordinator().into(),
                mesh: broker.mesh().map(SocketAddr::from),
                derp_host: broker.derp().host().to_owned(),
                derp: broker.derp().address().into(),
                derp_extra_roots,
                dial: direct_ipv4_dial(),
                refusal: codewire_daemon::platform_refusal::PlatformRefusal::default(),
            },
        );
    let route = broker
        .as_ref()
        .map(|broker| (SocketAddr::from(broker.binding()), direct_ipv4_dial()));
    let client = Arc::new(build_binding_client(
        &binding_url,
        &context.hosted_paths,
        &context.hosted_paths.binding_token,
        route.clone(),
    )?);
    // Dedicated host-only projected token (`codewire.internal.sandbox-api-proxy.v1`)
    // for `IssueSandboxApiToken` (#8587); never forwarded into the guest VM.
    let api_proxy_client = Arc::new(build_binding_client(
        &binding_url,
        &context.hosted_paths,
        &context.hosted_paths.sandbox_api_proxy_token,
        route,
    )?);

    // Run the host-side sandbox API proxy (`vsock:7785`) alongside the tailnet
    // peer so guest `cw` reaches `/codewire/run/cw-api.sock` with zero bearer
    // tokens inside the VM (#6978).
    let api_addr = std::env::var(codewire_daemon_proto::API_ADDR_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<SocketAddr>().ok())
        .or_else(|| broker.as_ref().map(|b| SocketAddr::from(b.coordinator())));
    let _api_proxy = AbortOnDrop(tokio::spawn({
        let client = Arc::clone(&api_proxy_client);
        let vsock_socket = context.vsock_socket.clone();
        let extra_roots = context.hosted_paths.coordinator_extra_roots.join("ca.crt");
        let api_proxy_preface = context.api_proxy_preface.clone();
        let shutdown = context.shutdown.clone();
        async move {
            if let Err(error) = crate::pod_api_proxy::run_host_api_proxy(
                client,
                vsock_socket,
                api_addr,
                extra_roots,
                api_proxy_preface,
                shutdown,
            )
            .await
            {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "pod-runtime sandbox API proxy exited with error"
                );
            }
        }
    }));

    let Some((environment_id, grant)) = wait_for_bound_access(
        &client,
        &pod_uid,
        &context.bound_notify,
        context.shutdown.clone(),
    )
    .await
    else {
        return Ok(());
    };

    let plane: Arc<dyn AccessControlPlane> = client;
    let grants = AccessGrants::new(Arc::clone(&plane), grant);
    let _keep_fresh = AbortOnDrop(tokio::spawn(
        grants.clone().keep_fresh(context.shutdown.clone()),
    ));
    let mut coordinator = PublicCoordinator::with_extra_roots_mount(
        &context.hosted_paths.coordinator_extra_roots,
        "ca.crt",
    );
    if let Some(platform) = platform.as_ref() {
        coordinator = coordinator.on_platform(platform);
    }
    let ssh = Arc::new(PodTailnetSshSplice::for_vsock(
        context.vsock_socket,
        context.wake_vm,
        context.shutdown.clone(),
    ));
    // Never forward tailnet app ports into `pod-runtime`'s own loopback; SSH
    // `-L` inside the guest SSH server and the preview proxy on Pod `:7777`
    // reach workload ports inside the VM.
    let (_no_ports, app_ports) = watch::channel(AppPorts::new());
    let config = DaemonTailnetConfig {
        environment_id,
        udp_listen_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, WORKSPACE_TAILNET_UDP_PORT)),
        inherited_udp_socket: Some(context.udp_socket),
        reserved_ports: BTreeSet::new(),
        platform,
        quiet: codewire_workspace_access::quiet::PlatformQuiet::new(),
    };
    daemon_tailnet::run(
        config,
        grants,
        plane,
        Arc::new(coordinator),
        ssh,
        app_ports,
        context.shutdown,
    )
    .await
    .context("run pod-runtime host-terminated workspace tailnet")
}

fn build_binding_client(
    binding_url: &str,
    hosted_paths: &codewire_local_vmm::pod_runtime::HostedPaths,
    token_path: &std::path::Path,
    route: Option<(SocketAddr, codewire_tls::PeerDial)>,
) -> anyhow::Result<BindingClient> {
    let roots_file = hosted_paths.binding_tls_roots.join("ca.crt");
    BindingClient::routed(
        binding_url,
        BindingRoots::Mounted(&roots_file),
        token_path,
        BindTiming {
            wait_seconds: 0,
            ..BindTiming::default()
        },
        route,
    )
    .context("configure workspace binding client for pod-runtime tailnet")
}

/// Waits for a guest `bound`/`rebind-ok` signal or published-port (`7777`/`2222`)
/// ingress so `pod-runtime` makes zero `BindWorkspace` calls while unbound in a
/// warm pool, then polls `BindWorkspace(wait_seconds=0)` until the binding and
/// grant are observed.
async fn wait_for_bound_access(
    client: &BindingClient,
    pod_uid: &str,
    bound_notify: &tokio::sync::Notify,
    mut shutdown: watch::Receiver<bool>,
) -> Option<(Uuid, WorkspaceAccessGrant)> {
    loop {
        tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => return None,
            () = bound_notify.notified() => {}
        }
        let burst_deadline = tokio::time::Instant::now() + BIND_BURST_WINDOW;
        let mut backoff = BIND_INITIAL_BACKOFF;
        loop {
            match client.fetch_bound_access(pod_uid).await {
                Ok((environment_id, Some(grant))) => return Some((environment_id, grant)),
                Ok((environment_id, None)) => {
                    tracing::info!(
                        environment_id = %environment_id,
                        "binding carries no tailnet access; pod-runtime host tailnet inactive"
                    );
                    return None;
                }
                Err(AttemptError::NotFound) if tokio::time::Instant::now() >= burst_deadline => {
                    // Still unbound after the wake burst; go back to idle wait
                    // until the next bind or published-port notification arrives.
                    break;
                }
                Err(error) => {
                    tracing::debug!(
                        ?error,
                        retry_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                        "pod-runtime waiting for workspace binding"
                    );
                }
            }
            tokio::select! {
                _ = shutdown.wait_for(|stopped| *stopped) => return None,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(BIND_MAX_BACKOFF);
        }
    }
}

#[cfg(test)]
mod tests;
