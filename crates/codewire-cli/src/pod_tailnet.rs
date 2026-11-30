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
    HOSTED_INGRESS_IDLE, HOSTED_INGRESS_MAX_JOINS, join_until_idle,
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
/// After a published-port notification, keep checking `BindWorkspace` for up
/// to this window so the guest daemon has time to finish its own bind and
/// `RecordHostKey` before returning to idle wait if the Pod is still unbound.
const BIND_BURST_WINDOW: Duration = Duration::from_secs(30);

/// Runs `cw __pod-runtime` with host-terminated direct-UDP tailnet enabled.
pub(crate) async fn run_pod_runtime() -> anyhow::Result<()> {
    codewire_local_vmm::pod_runtime::run_pod_runtime_with_tailnet(Some(Arc::new(
        PodTailnetLauncher,
    )))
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
    async fn connect(&self) -> io::Result<tokio::net::UnixStream>;
}

struct VsocksGuestSshDialer {
    vsock_socket: PathBuf,
    wake_vm: WakeVmFn,
}

#[async_trait]
impl GuestSshDialer for VsocksGuestSshDialer {
    async fn connect(&self) -> io::Result<tokio::net::UnixStream> {
        connect_guest_ssh(&self.vsock_socket, &self.wake_vm).await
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
        let guest = tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => return,
            connected = self.dialer.connect() => match connected {
                Ok(guest) => guest,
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
            _ = join_until_idle(stream, guest, HOSTED_INGRESS_IDLE) => {}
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
    let client = Arc::new(
        BindingClient::routed(
            &binding_url,
            BindingRoots::Mounted(&context.hosted_paths.binding_tls_roots),
            &context.hosted_paths.binding_token,
            BindTiming {
                wait_seconds: 0,
                ..BindTiming::default()
            },
            route,
        )
        .context("configure workspace binding client for pod-runtime tailnet")?,
    );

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
    let mut coordinator = PublicCoordinator::with_extra_roots_file(
        context.hosted_paths.coordinator_extra_roots.join("ca.crt"),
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

/// Waits for a published-port (`7777`/`2222`) or restore `rebind-ok` signal so
/// `pod-runtime` makes zero `BindWorkspace` calls while unbound in a warm pool,
/// then polls `BindWorkspace(wait_seconds=0)` until the binding and grant are
/// observed.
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
                    // until the next published-port connection arrives.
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
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use codewire_local_vmm::pod_runtime::bind_exclusive_udp_at;
    use codewire_tailnet::conn::{
        Conn, Options as ConnOptions, PeerTransport, Transport, WgDatagram,
    };
    use codewire_tailnet::derp::NodePublic as DerpPublic;
    use codewire_tailnet::direct_udp::{self, Options as DirectUdpOptions};
    use codewire_tailnet::disco::DiscoPrivate;
    use codewire_tailnet::node::{AddrPort, DiscoPublic, Node, NodePublic, Prefix};
    use codewire_tailnet::wg::{PublicKey, StaticSecret};
    use rand::rngs::OsRng;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;
    use tokio::sync::mpsc;

    use super::*;

    const POD_TAILNET_IP: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    const CLIENT_TAILNET_IP: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);

    fn conn_options(
        secret: &StaticSecret,
        disco: DiscoPrivate,
        ip: Ipv6Addr,
        endpoints: Vec<AddrPort>,
    ) -> ConnOptions {
        ConnOptions {
            id: Uuid::new_v4(),
            addresses: vec![Prefix::new(IpAddr::V6(ip), 128)],
            endpoints,
            private_key: Some(secret.clone()),
            disco_private: Some(disco),
        }
    }

    fn peer_node(key: NodePublic, disco: DiscoPublic, endpoint: SocketAddr, ip: Ipv6Addr) -> Node {
        Node {
            id: Uuid::new_v4(),
            as_of: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            key,
            disco_key: disco,
            preferred_derp: 1,
            derp_latency: None,
            endpoints: vec![AddrPort(endpoint)],
            addresses: vec![Prefix::new(IpAddr::V6(ip), 128)],
        }
    }

    fn fallback_pair(a_key: NodePublic, b_key: NodePublic) -> (Transport, Transport) {
        let (a_out_tx, mut a_out_rx) = mpsc::unbounded_channel::<WgDatagram>();
        let (b_out_tx, mut b_out_rx) = mpsc::unbounded_channel::<WgDatagram>();
        let (a_in_tx, a_in_rx) = mpsc::unbounded_channel::<WgDatagram>();
        let (b_in_tx, b_in_rx) = mpsc::unbounded_channel::<WgDatagram>();
        tokio::spawn(async move {
            while let Some(dg) = a_out_rx.recv().await {
                let _ = b_in_tx.send(WgDatagram {
                    peer: DerpPublic::from_raw(*a_key.as_bytes()),
                    data: dg.data,
                });
            }
        });
        tokio::spawn(async move {
            while let Some(dg) = b_out_rx.recv().await {
                let _ = a_in_tx.send(WgDatagram {
                    peer: DerpPublic::from_raw(*b_key.as_bytes()),
                    data: dg.data,
                });
            }
        });
        (
            Transport {
                to_transport: a_out_tx,
                from_transport: a_in_rx,
                peer_updates: None,
                path_probe: None,
                local_endpoint_updates: None,
            },
            Transport {
                to_transport: b_out_tx,
                from_transport: b_in_rx,
                peer_updates: None,
                path_probe: None,
                local_endpoint_updates: None,
            },
        )
    }

    struct FakeGuestSsh {
        wakes: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl GuestSshDialer for FakeGuestSsh {
        async fn connect(&self) -> io::Result<UnixStream> {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            let (host_end, mut guest_end) = UnixStream::pair()?;
            tokio::spawn(async move {
                let mut buf = [0_u8; 256];
                while let Ok(n) = guest_end.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if guest_end.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(host_end)
        }
    }

    #[tokio::test]
    async fn authenticated_direct_udp_splices_into_guest_ssh_and_drops_unauthenticated_udp() {
        let pod_secret = StaticSecret::random_from_rng(OsRng);
        let client_secret = StaticSecret::random_from_rng(OsRng);
        let pod_node = NodePublic::from_raw(PublicKey::from(&pod_secret).to_bytes());
        let client_node = NodePublic::from_raw(PublicKey::from(&client_secret).to_bytes());
        let pod_disco = DiscoPrivate::generate(&mut OsRng);
        let client_disco = DiscoPrivate::generate(&mut OsRng);

        // Bind Pod UDP exclusively just as `pod-runtime` does at startup.
        let held_pod_socket =
            bind_exclusive_udp_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let pod_udp_addr = held_pod_socket.local_addr().unwrap();
        let client_socket =
            bind_exclusive_udp_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client_udp_addr = client_socket.local_addr().unwrap();

        let (pod_fallback, client_fallback) = fallback_pair(pod_node, client_node);
        let (pod_transport, pod_handle) = direct_udp::wrap_transport(
            pod_fallback,
            DirectUdpOptions::new(
                pod_udp_addr,
                vec![pod_udp_addr],
                pod_node,
                pod_disco.clone(),
            )
            .with_bound_socket(held_pod_socket.try_clone().unwrap()),
        )
        .await
        .unwrap();
        let (client_transport, client_handle) = direct_udp::wrap_transport(
            client_fallback,
            DirectUdpOptions::new(
                client_udp_addr,
                vec![client_udp_addr],
                client_node,
                client_disco.clone(),
            )
            .with_bound_socket(client_socket.try_clone().unwrap()),
        )
        .await
        .unwrap();

        let pod_conn = Conn::new(
            conn_options(
                &pod_secret,
                pod_disco.clone(),
                POD_TAILNET_IP,
                pod_handle.advertised_endpoints(),
            ),
            pod_transport,
        )
        .unwrap();
        let client_conn = Conn::new(
            conn_options(
                &client_secret,
                client_disco.clone(),
                CLIENT_TAILNET_IP,
                client_handle.advertised_endpoints(),
            ),
            client_transport,
        )
        .unwrap();

        // 1. Unauthenticated UDP drop proof: an unauthorized sender sends
        // random bytes, a WireGuard-initiation-shaped packet, and a forged
        // disco packet to Pod's exclusive UDP socket and receives ZERO replies.
        let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker
            .send_to(b"arbitrary-exfil-probe", pod_udp_addr)
            .await
            .unwrap();
        let mut fake_wg_init = vec![0_u8; 148];
        fake_wg_init[0] = 1;
        attacker.send_to(&fake_wg_init, pod_udp_addr).await.unwrap();
        let mut fake_disco = Vec::from(&b"TS\xf0\x9f\x92\xac"[..]);
        fake_disco.extend_from_slice(&[0x42_u8; 32 + 24 + 32]);
        attacker.send_to(&fake_disco, pod_udp_addr).await.unwrap();
        let mut reply_buf = [0_u8; 1024];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(250),
                attacker.recv_from(&mut reply_buf)
            )
            .await
            .is_err(),
            "pod-runtime direct UDP socket must never reply to unauthenticated UDP senders"
        );

        // 2. Authenticated direct UDP splice proof: register authorized peer,
        // wait for verified DirectUdp path, dial :22, wake VM, and round-trip.
        let client_peer = peer_node(
            client_node,
            client_disco.public(),
            client_udp_addr,
            CLIENT_TAILNET_IP,
        );
        let pod_peer = peer_node(pod_node, pod_disco.public(), pod_udp_addr, POD_TAILNET_IP);
        pod_conn
            .update_peers(std::slice::from_ref(&client_peer))
            .unwrap();
        client_conn
            .update_peers(std::slice::from_ref(&pod_peer))
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if pod_conn.probe_peer_path(&client_peer).unwrap().transport == PeerTransport::DirectUdp
                && client_conn.probe_peer_path(&pod_peer).unwrap().transport
                    == PeerTransport::DirectUdp
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "direct UDP path did not verify in time"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let wakes = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let splice = Arc::new(PodTailnetSshSplice::with_dialer(
            Arc::new(FakeGuestSsh {
                wakes: Arc::clone(&wakes),
            }),
            stop_rx,
        ));
        let mut listener = pod_conn.listen("tcp", ":22").await.unwrap();
        let serve_task = tokio::spawn({
            let splice = Arc::clone(&splice);
            async move {
                if let Some(stream) = listener.accept().await {
                    splice.serve(stream).await;
                }
            }
        });

        let mut client_stream = tokio::time::timeout(
            Duration::from_secs(10),
            client_conn.dial_context_tcp(SocketAddr::new(IpAddr::V6(POD_TAILNET_IP), 22)),
        )
        .await
        .unwrap()
        .unwrap();
        let banner = b"SSH-2.0-direct-udp-host-terminated\r\n";
        client_stream.write_all(banner).await.unwrap();
        client_stream.flush().await.unwrap();
        let mut echoed = vec![0_u8; banner.len()];
        tokio::time::timeout(
            Duration::from_secs(10),
            client_stream.read_exact(&mut echoed),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&echoed, banner);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        stop_tx.send_replace(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), serve_task).await;
    }
}
