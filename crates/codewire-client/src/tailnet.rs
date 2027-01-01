use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{
    CodewireClient, CoordinatorHandlers, CoordinatorPeerSession, PrimaryCoordinateIdentity,
};
use anyhow::{Context, anyhow};
use codewire_tailnet::conn::{Conn, Options as ConnOptions, PeerPath, PeerTransport};
use codewire_tailnet::derp_transport::{DerpTarget, connect_derp_transport};
use codewire_tailnet::direct_udp;
use codewire_tailnet::disco::DiscoPrivate;
use codewire_tailnet::node::{Node, NodePublic, prefix_from_uuid};
use codewire_tailnet::wg::{PublicKey, StaticSecret};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::Message;
use url::Url;
use uuid::Uuid;

mod derp_map;
use derp_map::derp_target_from_platform_url;
pub use derp_map::{
    StunServer, derp_target_for_host, derp_target_from_map, resolve_stun_servers,
    stun_servers_from_map,
};

pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// How long `cw shell --stdio` waits for the path named by
/// `CW_TAILNET_EXPECTED_TRANSPORT` before dialing. With no expectation it
/// dials at once: WireGuard rides DERP until disco proves a UDP path, then
/// moves to it under the open stream.
pub const DEFAULT_DIRECT_WAIT: Duration = Duration::from_secs(2);
const DEFAULT_DIRECT_PROBE_PERIOD: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshTransportMode {
    Auto,
    Tailnet,
    WebSocket,
}

impl SshTransportMode {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::parse(&std::env::var("CW_SSH_TRANSPORT").unwrap_or_default())
    }

    /// Read a `CW_SSH_TRANSPORT` value; an unset variable is the empty string.
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "tailnet" | "wg" | "wireguard" => Ok(Self::Tailnet),
            "websocket" | "ws" => Ok(Self::WebSocket),
            value => anyhow::bail!(
                "invalid CW_SSH_TRANSPORT {value:?} (expected auto, tailnet, or websocket)"
            ),
        }
    }
}

pub async fn pipe_shell_stdio(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    mode: SshTransportMode,
) -> anyhow::Result<()> {
    match mode {
        SshTransportMode::WebSocket => {
            return pipe_websocket_stdio(client, org_id, environment_id).await;
        }
        SshTransportMode::Tailnet => {
            let tailnet = connect_tailnet_ssh(client, org_id, environment_id).await?;
            return tailnet.pipe_stdio().await;
        }
        SshTransportMode::Auto => {}
    }

    match connect_tailnet_ssh(client, org_id, environment_id).await {
        Ok(tailnet) => tailnet.pipe_stdio().await,
        Err(err) if !websocket_fallback_allowed(expected_transport_from_env()?) => Err(err),
        Err(err) => {
            if std::env::var_os("CW_DEBUG_TAILNET").is_some() {
                eprintln!("cw tailnet: tailnet SSH failed, falling back to WebSocket: {err:#}");
            }
            pipe_websocket_stdio(client, org_id, environment_id).await
        }
    }
}

/// A client-owned Tailnet transport whose coordinator task remains alive for
/// the lifetime of the connection.
pub struct TailnetConnection {
    stream: Option<codewire_tailnet::netstack::TcpStream>,
    // Drop `_coordinator_task` before `_conn` so the guard aborts the
    // coordinator task and closes the `Conn` immediately on drop.
    _coordinator_task: CoordinatorTaskGuard,
    _conn: Arc<Conn>,
}

impl TailnetConnection {
    /// Bridge this transport to the process standard streams. This is the CLI
    /// adapter; native applications consume the shared connection setup and
    /// own their renderer separately.
    pub async fn pipe_stdio(mut self) -> anyhow::Result<()> {
        let stream = self.stream.take().expect("tailnet stream present");
        pipe_stream_stdio(stream).await
    }
}

async fn connect_tailnet_ssh(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<TailnetConnection> {
    let dialed = dial_tailnet_ssh(
        client,
        org_id,
        environment_id,
        codewire_proto::codewire::internal::v1::CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_SSH,
    )
    .await?;
    Ok(TailnetConnection {
        stream: Some(dialed.stream),
        _coordinator_task: dialed.coordinator_task,
        _conn: dialed.conn,
    })
}

/// A TCP stream to the environment daemon's SSH port over its tailnet, with
/// the tailnet it rides.
pub(crate) struct DialedTailnetSsh {
    pub(crate) stream: codewire_tailnet::netstack::TcpStream,
    // Keep the coordinator task guarded until the caller explicitly hands it
    // off to a live `EnvironmentTailnet` or `TailnetConnection`, so cancelling
    // or failing mid-connect aborts the coordinator task and closes `conn`.
    pub(crate) coordinator_task: CoordinatorTaskGuard,
    pub(crate) conn: Arc<Conn>,
    /// Read by `tailnet_session` for the live path.
    #[cfg_attr(not(feature = "tailnet-session"), allow(dead_code))]
    pub(crate) peer: Node,
    #[cfg_attr(not(feature = "tailnet-session"), allow(dead_code))]
    pub(crate) environment_uuid: Uuid,
    #[cfg_attr(not(feature = "tailnet-session"), allow(dead_code))]
    pub(crate) dial_timeout: Duration,
}

/// Opens a fresh TCP stream to the environment daemon's SSH port (`:22`) over
/// an already-established tailnet [`Conn`].
#[cfg_attr(not(feature = "tailnet-session"), allow(dead_code))]
pub(crate) async fn dial_tailnet_ssh_tcp(
    conn: &Conn,
    environment_uuid: Uuid,
    dial_timeout: Duration,
) -> anyhow::Result<codewire_tailnet::netstack::TcpStream> {
    let agent_addr = prefix_from_uuid(&environment_uuid);
    let dst = SocketAddr::new(agent_addr.addr(), 22);
    let dial_started = Instant::now();
    let stream = tokio::time::timeout(dial_timeout, conn.dial_context_tcp(dst))
        .await
        .with_context(|| {
            format!(
                "tailnet TCP dial timed out after {}",
                humantime(dial_timeout)
            )
        })?
        .with_context(|| format!("tailnet TCP dial to {dst}"))?;
    debug_phase("tcp_dial", dial_started);
    Ok(stream)
}

/// Join the environment's tailnet and dial its daemon's SSH port, as
/// `cw shell --stdio` does: at once, on DERP, unless
/// `CW_TAILNET_EXPECTED_TRANSPORT` names a path to wait for.
pub(crate) async fn dial_tailnet_ssh(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    surface: codewire_proto::codewire::internal::v1::CoordinateClientSurface,
) -> anyhow::Result<DialedTailnetSsh> {
    let peer_timeout = duration_from_env("CW_TAILNET_PEER_TIMEOUT", DEFAULT_PEER_TIMEOUT, false);
    let dial_timeout = duration_from_env("CW_TAILNET_DIAL_TIMEOUT", DEFAULT_DIAL_TIMEOUT, false);
    let force_derp = std::env::var_os("CW_DERP_ONLY").is_some();
    let expected_transport = expected_transport_from_env()?;
    let direct_wait = ssh_path_wait(
        expected_transport,
        duration_from_env("CW_TAILNET_DIRECT_WAIT", DEFAULT_DIRECT_WAIT, true),
    );

    let started = Instant::now();
    let session = connect_tailnet_session(
        client,
        org_id,
        environment_id,
        surface,
        peer_timeout,
        force_derp,
    )
    .await?;
    debug_phase("session", started);
    let path_started = Instant::now();
    wait_for_preferred_path(
        &session.conn,
        &session.peer,
        direct_wait,
        expected_transport,
    )
    .await?;
    debug_phase("path", path_started);

    let stream =
        dial_tailnet_ssh_tcp(&session.conn, session.environment_uuid, dial_timeout).await?;

    Ok(DialedTailnetSsh {
        stream,
        coordinator_task: session.coordinator_task,
        conn: session.conn,
        peer: session.peer,
        environment_uuid: session.environment_uuid,
        dial_timeout,
    })
}

/// How long an SSH connection waits for a better path before dialing. Only an
/// explicit expectation waits; otherwise the stream starts on DERP and the
/// transport upgrades it in place once disco proves a UDP path.
/// An expected tailnet path is an assertion about how the connection was
/// carried, so a tailnet failure must not succeed over WebSocket instead.
fn websocket_fallback_allowed(expected: ExpectedTransport) -> bool {
    expected == ExpectedTransport::Any
}

fn ssh_path_wait(expected: ExpectedTransport, configured: Duration) -> Duration {
    match expected {
        ExpectedTransport::Any => Duration::ZERO,
        ExpectedTransport::DirectUdp
        | ExpectedTransport::PeerRelay
        | ExpectedTransport::DerpRelay => configured,
    }
}

/// Native application façade over the single generated Connect client.
///
/// It adds only native-session and Tailnet lifecycle ergonomics. Auth,
/// generated service calls, and error handling stay owned by `CodewireClient`.
#[derive(Clone)]
pub struct NativeClientFacade {
    client: CodewireClient,
}

impl NativeClientFacade {
    pub fn new(client: CodewireClient) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &CodewireClient {
        &self.client
    }

    /// Start an interactive shell through the typed Connect Run stream.
    pub async fn start_environment_shell(
        &self,
        org_id: impl Into<String>,
        environment_id: impl Into<String>,
        columns: u32,
        rows: u32,
    ) -> Result<crate::RunSession, crate::ClientError> {
        self.client
            .run(native_shell_start(org_id, environment_id, columns, rows))
            .await
    }

    /// Establish the reusable client-side Tailnet connection used by native
    /// consumers that need the permanent SSH transport.
    pub async fn connect_tailnet(
        &self,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<TailnetConnection> {
        connect_tailnet_ssh(&self.client, org_id, environment_id).await
    }
}

fn native_shell_start(
    org_id: impl Into<String>,
    environment_id: impl Into<String>,
    columns: u32,
    rows: u32,
) -> crate::RunStart {
    crate::RunStart {
        org_id: org_id.into(),
        environment_id: environment_id.into(),
        command: vec!["/bin/sh".to_string()],
        allocate_tty: true,
        term: "xterm-256color".to_string(),
        columns,
        rows,
        ..Default::default()
    }
}

pub(crate) struct CoordinatorTaskGuard {
    handle: Option<tokio::task::JoinHandle<crate::coordinator::Error>>,
    conn: std::sync::Weak<Conn>,
}

impl CoordinatorTaskGuard {
    pub(crate) fn new(
        handle: tokio::task::JoinHandle<crate::coordinator::Error>,
        conn: &Arc<Conn>,
    ) -> Self {
        Self {
            handle: Some(handle),
            conn: Arc::downgrade(conn),
        }
    }

    #[cfg_attr(not(feature = "tailnet-session"), allow(dead_code))]
    pub(crate) fn into_handle(mut self) -> tokio::task::JoinHandle<crate::coordinator::Error> {
        self.handle
            .take()
            .expect("coordinator task handle taken more than once")
    }
}

impl Drop for CoordinatorTaskGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
            if let Some(conn) = self.conn.upgrade() {
                conn.close();
            }
        }
    }
}

struct TailnetSession {
    environment_uuid: Uuid,
    conn: Arc<Conn>,
    peer: Node,
    coordinator_task: CoordinatorTaskGuard,
    derp_map: Option<Value>,
    direct_udp: Option<direct_udp::Handle>,
}

/// One connection's own tailnet identity. Every connection makes a new one
/// and none is stored: the coordinator binds a node key to the principal and
/// environment that announced it for seven days (#5120), so a key carried past
/// a sign-out or an account switch would be refused to the next account.
struct LocalNode {
    id: Uuid,
    secret: StaticSecret,
    key: NodePublic,
}

impl LocalNode {
    fn fresh() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        Self {
            id: Uuid::new_v4(),
            key: NodePublic::from_raw(PublicKey::from(&secret).to_bytes()),
            secret,
        }
    }
}

/// Record one multiplexed `cw exec` access in the Sandbox audit log (#6189,
/// #6790) and re-verify coordinator authorization off the critical path.
/// Returns `Err(Some(refusal))` when the coordinator refuses access.
#[cfg(any(test, feature = "tailnet-session"))]
pub(crate) async fn record_warm_exec_access(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    timeout: Duration,
) -> Result<(), Option<crate::ClientError>> {
    let environment_uuid = Uuid::parse_str(environment_id).map_err(|_| None)?;
    let LocalNode {
        id: client_id,
        key: local_node_key,
        ..
    } = LocalNode::fresh();
    let disco_private = DiscoPrivate::generate(&mut OsRng);
    let initial_node = Node {
        id: client_id,
        as_of: time::OffsetDateTime::now_utc(),
        key: local_node_key,
        disco_key: disco_private.public(),
        preferred_derp: 1,
        derp_latency: None,
        addresses: vec![prefix_from_uuid(&client_id)],
        endpoints: Vec::new(),
    };
    let identity = PrimaryCoordinateIdentity::client(org_id, environment_uuid)
        .with_surface(
            codewire_proto::codewire::internal::v1::CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_EXEC,
        )
        .with_initial_node(initial_node);
    let mut session = client
        .connect_primary_coordinator_with_setup_timeout(identity, timeout)
        .await
        .map_err(crate::coordinator::Error::into_refusal)?;
    match tokio::time::timeout(timeout, session.close_and_drain()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into_refusal()),
        Err(_) => Err(None),
    }
}

async fn connect_tailnet_session(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    surface: codewire_proto::codewire::internal::v1::CoordinateClientSurface,
    peer_timeout: Duration,
    force_derp: bool,
) -> anyhow::Result<TailnetSession> {
    let environment_uuid = Uuid::parse_str(environment_id)
        .with_context(|| format!("parse environment ID {environment_id:?}"))?;
    let LocalNode {
        id: client_id,
        secret,
        key: local_node_key,
    } = LocalNode::fresh();
    let client_addr = prefix_from_uuid(&client_id);
    let disco_private = DiscoPrivate::generate(&mut OsRng);
    let initial_node = Node {
        id: client_id,
        as_of: time::OffsetDateTime::now_utc(),
        key: local_node_key,
        disco_key: disco_private.public(),
        preferred_derp: 1,
        derp_latency: None,
        addresses: vec![client_addr],
        endpoints: Vec::new(),
    };
    let identity = PrimaryCoordinateIdentity::client(org_id, environment_uuid)
        .with_surface(surface)
        .with_initial_node(initial_node);

    // Open one coordinator stream with `initial_node` pipelined right behind
    // `CoordinateHello`, so the coordinator registers `local_node_key` before
    // we dial DERP (eliminating DERP's 250-750 ms unknown-key admission hold).
    let phase = Instant::now();
    let mut coordinator = client
        .connect_primary_coordinator_with_setup_timeout(identity.clone(), peer_timeout)
        .await
        .context("set up typed coordinator session")?;
    debug_phase("coordinator", phase);
    let phase = Instant::now();
    let derp_map = Some(
        coordinator
            .wait_for_derp_map(peer_timeout)
            .await
            .context("fetch coordinator DERP map")?,
    );
    debug_phase("derp_map", phase);
    let derp_target = derp_target_from_map(derp_map.as_ref())
        .unwrap_or_else(|| derp_target_from_platform_url(client.server_url()));
    let suppress_peer_direct_udp = suppress_peer_direct_udp_from_env(force_derp);

    let stun_candidates = if force_derp {
        Vec::new()
    } else {
        stun_servers_from_map(derp_map.as_ref())
    };
    // Resolve STUN hostnames in the background so DERP-first connections do not
    // stall on public DNS before dialing WireGuard/SSH.
    let stun_lookup =
        (!stun_candidates.is_empty()).then(|| tokio::spawn(resolve_stun_servers(stun_candidates)));
    let phase = Instant::now();
    let fallback_transport = connect_derp_relay(&derp_target, &secret, peer_timeout).await?;
    debug_phase("derp_connect", phase);
    let phase = Instant::now();

    let (transport, endpoints, direct_udp) = if force_derp {
        (fallback_transport, Vec::new(), None)
    } else {
        let (transport, handle) = direct_udp::wrap_transport(
            fallback_transport,
            tailnet_direct_udp_options(
                local_node_key,
                disco_private.clone(),
                Vec::new(),
                suppress_peer_direct_udp,
            ),
        )
        .await
        .context("bind direct UDP transport")?;
        if let Some(stun_lookup) = stun_lookup {
            let stun_handle = handle.clone();
            tokio::spawn(async move {
                if let Ok(Ok(addrs)) = stun_lookup.await
                    && !addrs.is_empty()
                {
                    stun_handle.set_stun_servers(addrs);
                }
            });
        }
        let endpoints = handle.advertised_endpoints();
        (transport, endpoints, Some(handle))
    };

    let mut conn_options = ConnOptions::new(client_id);
    conn_options.addresses = vec![client_addr];
    conn_options.endpoints = endpoints;
    conn_options.private_key = Some(secret);
    conn_options.disco_private = Some(disco_private);
    debug_phase("direct_udp_bind", phase);
    let conn = Arc::new(Conn::new(conn_options, transport).context("create tailnet conn")?);
    conn.set_preferred_derp(1);
    let phase = Instant::now();

    let (target_peer, target_peer_rx) = watch::channel(None::<Node>);
    let coordinator_task = CoordinatorTaskGuard::new(
        spawn_coordinator_task(
            CoordinatorTask {
                conn: conn.clone(),
                client: client.clone(),
                identity,
                setup_timeout: peer_timeout,
                environment_uuid,
                target_peer,
                suppress_peer_direct_udp,
            },
            coordinator,
        ),
        &conn,
    );

    let peer = wait_for_target_peer(target_peer_rx, peer_timeout)
        .await
        .with_context(|| format!("wait for environment peer {environment_id}"))?;
    debug_phase("peer", phase);

    Ok(TailnetSession {
        environment_uuid,
        conn,
        peer,
        coordinator_task,
        derp_map,
        direct_udp,
    })
}

fn suppress_peer_direct_udp_from_env(force_derp: bool) -> bool {
    suppress_peer_direct_udp(
        force_derp,
        std::env::var_os("CW_TAILNET_SUPPRESS_PEER_DIRECT_UDP").is_some(),
    )
}

/// `requested` is whether `CW_TAILNET_SUPPRESS_PEER_DIRECT_UDP` is set.
fn suppress_peer_direct_udp(force_derp: bool, requested: bool) -> bool {
    !force_derp && requested
}

fn tailnet_direct_udp_options(
    local_node_key: NodePublic,
    local_disco: DiscoPrivate,
    stun_servers: Vec<SocketAddr>,
    suppress_peer_direct_udp: bool,
) -> direct_udp::Options {
    direct_udp::Options::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Vec::new(),
        local_node_key,
        local_disco,
    )
    .with_stun_servers(stun_servers)
    // Reach the peer over DERP at once; the mapped endpoint is published when
    // STUN answers, and a UDP path takes over once disco proves it.
    .with_stun_before_start(false)
    .with_peer_direct_udp_enabled(!suppress_peer_direct_udp)
    // The environment peer runs inside the sandbox: never let it steer this
    // client's UDP at loopback or private networks.
    .with_public_peer_endpoints_only(true)
}

/// The first wait before joining the coordinator again after a session
/// ends; each failed attempt doubles it up to [`COORDINATOR_REJOIN_MAX_DELAY`].
const COORDINATOR_REJOIN_INITIAL_DELAY: Duration = Duration::from_secs(1);
const COORDINATOR_REJOIN_MAX_DELAY: Duration = Duration::from_secs(10);

/// Keep this client in the environment's tailnet for the connection's life.
///
/// A session can end without either side choosing it (a network cut, a Wi-Fi
/// change, an edge restart). The coordinator then forgets this node, so the
/// daemon stops sending to it and the DERP relay refuses it (#3861). Join
/// again with the same node key, as the daemon does
/// (`workspace-access`'s `run_coordinator_sessions`); setting the node
/// callback publishes the current node first. The task ends only when the
/// coordinator refuses this client, for instance after its access is revoked
/// (#3828); the connection is then closed for its users.
struct CoordinatorTask {
    conn: Arc<Conn>,
    client: CodewireClient,
    identity: PrimaryCoordinateIdentity,
    setup_timeout: Duration,
    environment_uuid: Uuid,
    target_peer: watch::Sender<Option<Node>>,
    suppress_peer_direct_udp: bool,
}

fn spawn_coordinator_task(
    task: CoordinatorTask,
    first: CoordinatorPeerSession,
) -> tokio::task::JoinHandle<crate::coordinator::Error> {
    tokio::spawn(async move {
        let CoordinatorTask {
            conn,
            client,
            identity,
            setup_timeout,
            environment_uuid,
            target_peer,
            suppress_peer_direct_udp,
        } = task;
        let target_peer = &target_peer;
        let conn = &conn;
        keep_coordinator_sessions(
            first,
            || {
                client
                    .connect_primary_coordinator_with_setup_timeout(identity.clone(), setup_timeout)
            },
            |mut coordinator| async move {
                let (node_tx, node_rx) = mpsc::unbounded_channel();
                conn.set_node_callback(move |node| {
                    let _ = node_tx.send(node.clone());
                });
                let update_conn = conn.clone();
                let handlers = CoordinatorHandlers {
                    on_peers: move |nodes: &[Node]| {
                        let nodes = maybe_suppress_peer_direct_udp(nodes, suppress_peer_direct_udp);
                        let _ = update_conn.update_peers(&nodes);
                        if let Some(peer) = nodes.iter().find(|node| node.id == environment_uuid) {
                            target_peer.send_replace(Some(peer.clone()));
                        }
                    },
                    on_derp_map: |_| {},
                };
                let result = coordinator.run_with_node_updates(node_rx, handlers).await;
                conn.clear_node_callback();
                result
            },
        )
        .await
    })
}

/// Run `first`, then join again through `dial` whenever a session ends,
/// until the coordinator refuses this peer, and return the refusal. Waits
/// [`COORDINATOR_REJOIN_INITIAL_DELAY`] after a session ends and doubles the
/// wait after each failed join, up to [`COORDINATOR_REJOIN_MAX_DELAY`].
async fn keep_coordinator_sessions<D, DF, R, RF>(
    first: CoordinatorPeerSession,
    mut dial: D,
    mut run: R,
) -> crate::coordinator::Error
where
    D: FnMut() -> DF,
    DF: std::future::Future<Output = Result<CoordinatorPeerSession, crate::coordinator::Error>>,
    R: FnMut(CoordinatorPeerSession) -> RF,
    RF: std::future::Future<Output = Result<(), crate::coordinator::Error>>,
{
    let mut next = Some(first);
    let mut delay = COORDINATOR_REJOIN_INITIAL_DELAY;
    loop {
        let coordinator = match next.take() {
            Some(coordinator) => coordinator,
            None => match dial().await {
                Ok(coordinator) => {
                    debug_coordinator("rejoined", None);
                    coordinator
                }
                Err(error) if error.is_refusal() => {
                    debug_coordinator("refused", Some(&error));
                    return error;
                }
                Err(error) => {
                    debug_coordinator("rejoin failed", Some(&error));
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(COORDINATOR_REJOIN_MAX_DELAY);
                    continue;
                }
            },
        };
        delay = COORDINATOR_REJOIN_INITIAL_DELAY;
        match run(coordinator).await {
            Err(error) if error.is_refusal() => {
                debug_coordinator("refused", Some(&error));
                return error;
            }
            Err(error) => debug_coordinator("session failed", Some(&error)),
            Ok(()) => debug_coordinator("session ended", None),
        }
        tokio::time::sleep(delay).await;
    }
}

fn debug_coordinator(event: &str, error: Option<&crate::coordinator::Error>) {
    if std::env::var_os("CW_DEBUG_TAILNET").is_some() {
        match error {
            Some(error) => eprintln!("cw tailnet: coordinator {event}: {error}"),
            None => eprintln!("cw tailnet: coordinator {event}"),
        }
    }
}

fn maybe_suppress_peer_direct_udp(nodes: &[Node], suppress: bool) -> Vec<Node> {
    if !suppress {
        return nodes.to_vec();
    }
    nodes
        .iter()
        .cloned()
        .map(|mut node| {
            node.endpoints.clear();
            node
        })
        .collect()
}

/// The environment's node, once the coordinator has sent it. A watch keeps
/// the latest value, so a node that arrives before this starts waiting (the
/// coordinator often sends it during session setup, and the session replays
/// it as soon as its task starts) is still seen.
async fn wait_for_target_peer(
    mut target_peer: watch::Receiver<Option<Node>>,
    timeout: Duration,
) -> anyhow::Result<Node> {
    match tokio::time::timeout(timeout, target_peer.wait_for(Option::is_some)).await {
        Ok(Ok(peer)) => Ok(peer.clone().expect("waited for a node")),
        Ok(Err(_)) => Err(anyhow!(
            "coordinator session ended before the environment peer arrived"
        )),
        Err(_) => Err(anyhow!(
            "timeout waiting for peer update after {}",
            humantime(timeout)
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedTransport {
    Any,
    DirectUdp,
    PeerRelay,
    DerpRelay,
}

impl ExpectedTransport {
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "any" => Ok(Self::Any),
            "direct_udp" => Ok(Self::DirectUdp),
            "peer_relay" | "udp_relay" => Ok(Self::PeerRelay),
            "derp" | "derp_relay" => Ok(Self::DerpRelay),
            value => anyhow::bail!(
                "invalid transport {value:?} (expected any, direct_udp, udp_relay, or derp)"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::DirectUdp => "direct_udp",
            Self::PeerRelay => "udp_relay",
            Self::DerpRelay => "derp",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TailnetDiagnosticOptions {
    pub peer_timeout: Duration,
    pub direct_wait: Duration,
    pub force_derp: bool,
    pub expected_transport: ExpectedTransport,
}

#[derive(Clone, Debug, Serialize)]
pub struct EnvironmentTailnetDiagnostic {
    pub environment_id: String,
    pub server_url: String,
    pub forced_derp: bool,
    pub direct_wait: String,
    pub stages: Vec<TailnetDiagnosticStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<TailnetDerpMapDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<TailnetPeerDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_path: Option<TailnetPathDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_path: Option<TailnetPathDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<TailnetPeerRelayDiagnostic>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TailnetDiagnosticStage {
    pub name: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u128>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TailnetDerpMapDiagnostic {
    pub regions: usize,
    pub derp_nodes: usize,
    pub stun_nodes: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct TailnetPeerDiagnostic {
    pub id: String,
    pub preferred_derp: i32,
    pub endpoints: Vec<String>,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TailnetPathDiagnostic {
    pub ready: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derp_region_id: Option<i32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TailnetPeerRelayDiagnostic {
    pub state: &'static str,
    pub derp_disco_received: u64,
    pub notifications_opened: u64,
    pub notifications_unknown_peer: u64,
    pub notifications_received: u64,
    pub notification_actions: u64,
    pub notification_no_actions: u64,
    pub relay_disco_sent: u64,
    pub relay_disco_send_failures: u64,
    pub relay_disco_received: u64,
    pub relay_drops: u64,
    pub relay_unmatched: u64,
    pub relay_wg_sent: u64,
    pub relay_wg_received: u64,
}

pub async fn diagnose_environment_tailnet(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    options: TailnetDiagnosticOptions,
) -> EnvironmentTailnetDiagnostic {
    let mut diagnostic = EnvironmentTailnetDiagnostic {
        environment_id: environment_id.to_string(),
        server_url: client.server_url().to_string(),
        forced_derp: options.force_derp,
        direct_wait: humantime(options.direct_wait),
        stages: Vec::new(),
        derp_map: None,
        peer: None,
        direct_path: None,
        final_path: None,
        peer_relay: None,
    };

    let started = Instant::now();
    let session = match connect_tailnet_session(
        client,
        org_id,
        environment_id,
        codewire_proto::codewire::internal::v1::CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_SSH,
        options.peer_timeout,
        options.force_derp,
    )
    .await
    {
        Ok(session) => {
            diagnostic.derp_map = derp_map_diagnostic(session.derp_map.as_ref());
            diagnostic.peer = Some(peer_diagnostic(&session.peer));
            diagnostic.stages.push(stage_ok(
                "session",
                "connected to coordinator and peer",
                started,
            ));
            session
        }
        Err(err) => {
            diagnostic
                .stages
                .push(stage_fail("session", err.to_string(), started));
            return diagnostic;
        }
    };

    let initial_path = probe_path_diagnostic(&session.conn, &session.peer);
    diagnostic.direct_path = Some(initial_path.clone());
    let wait_started = Instant::now();
    match wait_for_preferred_path(
        &session.conn,
        &session.peer,
        options.direct_wait,
        options.expected_transport,
    )
    .await
    {
        Ok(()) => {
            let final_path = probe_path_diagnostic(&session.conn, &session.peer);
            diagnostic.final_path = Some(final_path.clone());
            diagnostic.stages.push(stage_ok(
                "path",
                format!(
                    "transport={} expected={}",
                    final_path.transport,
                    options.expected_transport.as_str()
                ),
                wait_started,
            ));
        }
        Err(err) => diagnostic
            .stages
            .push(stage_fail("path", err.to_string(), wait_started)),
    }
    if diagnostic.final_path.is_none() {
        diagnostic.final_path = Some(probe_path_diagnostic(&session.conn, &session.peer));
    }
    diagnostic.peer_relay = session
        .direct_udp
        .as_ref()
        .map(|handle| peer_relay_diagnostic(handle, &session.peer));
    diagnostic
}

fn peer_relay_diagnostic(handle: &direct_udp::Handle, peer: &Node) -> TailnetPeerRelayDiagnostic {
    let stats = handle.stats();
    let state = match handle.peer_relay_endpoint_state(&peer.key, &peer.disco_key) {
        direct_udp::PeerRelayEndpointState::Missing => "missing",
        direct_udp::PeerRelayEndpointState::Negotiating => "negotiating",
        direct_udp::PeerRelayEndpointState::Active => "active",
    };
    TailnetPeerRelayDiagnostic {
        state,
        derp_disco_received: stats.disco_derp_received,
        notifications_opened: stats.peer_relay_notifications_opened,
        notifications_unknown_peer: stats.peer_relay_notifications_unknown_peer,
        notifications_received: stats.peer_relay_notifications_received,
        notification_actions: stats.peer_relay_notification_actions,
        notification_no_actions: stats.peer_relay_notification_no_actions,
        relay_disco_sent: stats.peer_relay_disco_sent,
        relay_disco_send_failures: stats.peer_relay_disco_send_failures,
        relay_disco_received: stats.peer_relay_disco_received,
        relay_drops: stats.peer_relay_drops,
        relay_unmatched: stats.peer_relay_unmatched,
        relay_wg_sent: stats.peer_relay_wg_sent,
        relay_wg_received: stats.peer_relay_wg_received,
    }
}

async fn wait_for_preferred_path(
    conn: &Conn,
    peer: &Node,
    wait: Duration,
    expected: ExpectedTransport,
) -> anyhow::Result<()> {
    if wait.is_zero() || std::env::var_os("CW_DERP_ONLY").is_some() {
        debug_path_probe(conn.probe_peer_path(peer)?.transport);
        return validate_expected_path(conn, peer, expected);
    }

    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let path = conn.probe_peer_path(peer)?;
        if preferred_transport_ready(expected, path.transport) {
            debug_path_probe(path.transport);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            debug_path_probe(path.transport);
            validate_expected_path(conn, peer, expected)?;
            return Ok(());
        }
        tokio::time::sleep(DEFAULT_DIRECT_PROBE_PERIOD).await;
    }
}

fn preferred_transport_ready(expected: ExpectedTransport, actual: PeerTransport) -> bool {
    match expected {
        ExpectedTransport::Any => actual == PeerTransport::DirectUdp,
        ExpectedTransport::DirectUdp => actual == PeerTransport::DirectUdp,
        ExpectedTransport::PeerRelay => actual == PeerTransport::PeerRelay,
        ExpectedTransport::DerpRelay => actual == PeerTransport::DerpRelay,
    }
}

fn validate_expected_path(
    conn: &Conn,
    peer: &Node,
    expected: ExpectedTransport,
) -> anyhow::Result<()> {
    let path = conn.probe_peer_path(peer)?;
    match (expected, path.transport) {
        (ExpectedTransport::Any, _) => Ok(()),
        (ExpectedTransport::DirectUdp, PeerTransport::DirectUdp) => Ok(()),
        (ExpectedTransport::PeerRelay, PeerTransport::PeerRelay) => Ok(()),
        (ExpectedTransport::DerpRelay, PeerTransport::DerpRelay) => Ok(()),
        (ExpectedTransport::DirectUdp, other) => {
            anyhow::bail!(
                "expected direct_udp transport, got {}",
                transport_name(other)
            )
        }
        (ExpectedTransport::PeerRelay, other) => {
            anyhow::bail!(
                "expected udp_relay transport, got {}",
                transport_name(other)
            )
        }
        (ExpectedTransport::DerpRelay, other) => {
            anyhow::bail!("expected derp transport, got {}", transport_name(other))
        }
    }
}

fn derp_map_diagnostic(map: Option<&Value>) -> Option<TailnetDerpMapDiagnostic> {
    let regions = map?.get("Regions")?.as_object()?;
    let mut derp_nodes = 0usize;
    let mut stun_nodes = 0usize;
    for region in regions.values() {
        let Some(nodes) = region.get("Nodes").and_then(Value::as_array) else {
            continue;
        };
        for node in nodes {
            let stun_only = node
                .get("STUNOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !stun_only {
                derp_nodes += 1;
            }
            // A relay node publishes `STUNPort: -1`: it serves no STUN.
            if node
                .get("STUNPort")
                .and_then(Value::as_i64)
                .is_some_and(|port| port > 0)
            {
                stun_nodes += 1;
            }
        }
    }
    Some(TailnetDerpMapDiagnostic {
        regions: regions.len(),
        derp_nodes,
        stun_nodes,
    })
}

fn peer_diagnostic(peer: &Node) -> TailnetPeerDiagnostic {
    TailnetPeerDiagnostic {
        id: peer.id.to_string(),
        preferred_derp: peer.preferred_derp,
        endpoints: peer
            .endpoints
            .iter()
            .map(|endpoint| endpoint.0.to_string())
            .collect(),
        addresses: peer
            .addresses
            .iter()
            .map(|address| address.to_string())
            .collect(),
    }
}

fn probe_path_diagnostic(conn: &Conn, peer: &Node) -> TailnetPathDiagnostic {
    match conn.probe_peer_path(peer) {
        Ok(path) => {
            let ready = path.transport != PeerTransport::Unknown;
            path_diagnostic(path, ready, String::new())
        }
        Err(err) => TailnetPathDiagnostic {
            ready: false,
            transport: String::new(),
            endpoint: String::new(),
            derp_region_id: None,
            error: err.to_string(),
        },
    }
}

fn path_diagnostic(path: PeerPath, ready: bool, error: String) -> TailnetPathDiagnostic {
    TailnetPathDiagnostic {
        ready,
        transport: transport_name(path.transport).to_string(),
        endpoint: path
            .endpoint
            .map(|endpoint| endpoint.to_string())
            .unwrap_or_default(),
        derp_region_id: path.derp_region_id,
        error,
    }
}

fn stage_ok(
    name: impl Into<String>,
    detail: impl Into<String>,
    started: Instant,
) -> TailnetDiagnosticStage {
    TailnetDiagnosticStage {
        name: name.into(),
        status: "ok",
        detail: detail.into(),
        duration_ms: Some(started.elapsed().as_millis()),
    }
}

fn stage_fail(
    name: impl Into<String>,
    detail: impl Into<String>,
    started: Instant,
) -> TailnetDiagnosticStage {
    TailnetDiagnosticStage {
        name: name.into(),
        status: "fail",
        detail: detail.into(),
        duration_ms: Some(started.elapsed().as_millis()),
    }
}

fn expected_transport_from_env() -> anyhow::Result<ExpectedTransport> {
    expected_transport_from(&std::env::var("CW_TAILNET_EXPECTED_TRANSPORT").unwrap_or_default())
}

/// Read a `CW_TAILNET_EXPECTED_TRANSPORT` value; an unset variable is the
/// empty string.
fn expected_transport_from(value: &str) -> anyhow::Result<ExpectedTransport> {
    ExpectedTransport::parse(value)
        .map_err(|err| anyhow!("invalid CW_TAILNET_EXPECTED_TRANSPORT: {err}"))
}

pub(crate) fn debug_phase(phase: &str, started: Instant) {
    if std::env::var_os("CW_DEBUG_TAILNET").is_some() {
        eprintln!(
            "cw tailnet: phase={phase} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
}

fn debug_path_probe(transport: PeerTransport) {
    if std::env::var_os("CW_DEBUG_TAILNET").is_some() {
        eprintln!(
            "cw tailnet: path probe transport={}",
            transport_name(transport)
        );
    }
}

fn transport_name(transport: PeerTransport) -> &'static str {
    match transport {
        PeerTransport::DirectUdp => "direct_udp",
        PeerTransport::PeerRelay => "udp_relay",
        PeerTransport::DerpRelay => "derp",
        PeerTransport::Unknown => "unknown",
    }
}

async fn pipe_stream_stdio<S>(stream: S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut stream_rx, mut stream_tx) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = crate::stdio_heard::stdout();

    let stdin_to_stream = async {
        tokio::io::copy(&mut stdin, &mut stream_tx)
            .await
            .context("copy stdin to SSH stream")?;
        let _ = stream_tx.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };
    let stream_to_stdout = async {
        tokio::io::copy(&mut stream_rx, &mut stdout)
            .await
            .context("copy SSH stream to stdout")?;
        let _ = stdout.flush().await;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(stdin_to_stream);
    tokio::pin!(stream_to_stdout);

    tokio::select! {
        result = &mut stdin_to_stream => {
            result?;
            (&mut stream_to_stdout).await?;
        }
        result = &mut stream_to_stdout => result?,
    };
    Ok(())
}

async fn pipe_websocket_stdio(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<()> {
    let token = client.bearer_token().await?;
    let url = ssh_proxy_url(client.server_url(), org_id, environment_id)?;
    let parsed = Url::parse(&url).context("parse SSH WebSocket proxy URL")?;
    let mut request = url
        .into_client_request()
        .map_err(|err| anyhow!("invalid WebSocket request: {err}"))?;
    let headers = request.headers_mut();
    headers.insert("Sec-WebSocket-Protocol", HeaderValue::from_static("ssh"));
    headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
            .context("build authorization header")?,
    );
    let host = parsed
        .host()
        .ok_or_else(|| anyhow!("SSH WebSocket proxy URL has no host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("SSH WebSocket proxy URL has unsupported scheme"))?;
    let tcp = match host {
        url::Host::Domain(domain) => tokio::net::TcpStream::connect((domain, port)).await,
        url::Host::Ipv4(ip) => tokio::net::TcpStream::connect((ip, port)).await,
        url::Host::Ipv6(ip) => tokio::net::TcpStream::connect((ip, port)).await,
    }
    .context("connect SSH WebSocket proxy")?;

    match parsed.scheme() {
        "ws" => {
            let (ws, _) = tokio_tungstenite::client_async(request, tcp)
                .await
                .context("connect SSH WebSocket proxy")?;
            pipe_websocket_stream_stdio(ws).await
        }
        "wss" => {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .context("configure WebSocket TLS protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let server_name = match host {
                url::Host::Domain(domain) => {
                    rustls_pki_types::ServerName::try_from(domain.to_owned())
                        .map_err(|err| anyhow!("invalid TLS server name {domain:?}: {err}"))?
                }
                url::Host::Ipv4(ip) => rustls_pki_types::ServerName::from(IpAddr::V4(ip)),
                url::Host::Ipv6(ip) => rustls_pki_types::ServerName::from(IpAddr::V6(ip)),
            };
            let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_config))
                .connect(server_name, tcp)
                .await
                .context("connect SSH WebSocket proxy TLS")?;
            let (ws, _) = tokio_tungstenite::client_async(request, tls)
                .await
                .context("connect SSH WebSocket proxy")?;
            pipe_websocket_stream_stdio(ws).await
        }
        scheme => Err(anyhow!("unsupported SSH WebSocket proxy scheme {scheme:?}")),
    }
}

async fn pipe_websocket_stream_stdio<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = crate::stdio_heard::stdout();
    let mut deferred_stdin = Vec::new();

    let mut initial = vec![0u8; 32 * 1024];
    let n = tokio::io::AsyncReadExt::read(&mut stdin, &mut initial).await?;
    if n == 0 {
        let _ = ws_tx.close().await;
        return Ok(());
    }
    let initial = &initial[..n];
    // OpenSSH may pipeline KEXINIT with its identification string. The
    // WebSocket fallback bridges to a russh server behind Kubernetes, so keep
    // the SSH identification exchange ordered before forwarding deferred KEX.
    let initial_send_len = ssh_identification_prefix_len(initial).unwrap_or(initial.len());
    ws_tx
        .send(Message::Binary(initial[..initial_send_len].to_vec().into()))
        .await
        .context("write SSH WebSocket frame")?;
    deferred_stdin.extend_from_slice(&initial[initial_send_len..]);

    if !deferred_stdin.is_empty() {
        while let Some(frame) = ws_rx.next().await {
            match write_websocket_ssh_frame(&mut stdout, frame.context("read SSH WebSocket frame")?)
                .await?
            {
                WebsocketFrameDisposition::Data => break,
                WebsocketFrameDisposition::Skip => {}
                WebsocketFrameDisposition::Closed => return Ok(()),
            }
        }
    }

    let stdin_to_ws = async {
        if !deferred_stdin.is_empty() {
            ws_tx
                .send(Message::Binary(deferred_stdin.into()))
                .await
                .context("write SSH WebSocket frame")?;
        }
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut stdin, &mut buf).await?;
            if n == 0 {
                let _ = ws_tx.close().await;
                return Ok::<(), anyhow::Error>(());
            }
            ws_tx
                .send(Message::Binary(buf[..n].to_vec().into()))
                .await
                .context("write SSH WebSocket frame")?;
        }
    };
    let ws_to_stdout = async {
        while let Some(frame) = ws_rx.next().await {
            if matches!(
                write_websocket_ssh_frame(&mut stdout, frame.context("read SSH WebSocket frame")?)
                    .await?,
                WebsocketFrameDisposition::Closed
            ) {
                break;
            }
        }
        stdout.flush().await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(stdin_to_ws);
    tokio::pin!(ws_to_stdout);

    tokio::select! {
        result = &mut stdin_to_ws => {
            result?;
            (&mut ws_to_stdout).await
        }
        result = &mut ws_to_stdout => result,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WebsocketFrameDisposition {
    Data,
    Skip,
    Closed,
}

async fn write_websocket_ssh_frame<W>(
    stdout: &mut W,
    frame: Message,
) -> anyhow::Result<WebsocketFrameDisposition>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    match frame {
        Message::Binary(data) => {
            tokio::io::AsyncWriteExt::write_all(stdout, &data).await?;
            stdout.flush().await?;
            Ok(WebsocketFrameDisposition::Data)
        }
        Message::Text(data) => {
            tokio::io::AsyncWriteExt::write_all(stdout, data.as_bytes()).await?;
            stdout.flush().await?;
            Ok(WebsocketFrameDisposition::Data)
        }
        // A close other than the end of the session says why, so the user
        // sees it in place of OpenSSH's bare disconnect: "server restarting;
        // connect again" at a rollout, "access revoked" (#6100, #3586).
        Message::Close(Some(frame))
            if frame.code
                != tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal =>
        {
            Err(match frame.reason.as_str() {
                "" => anyhow!("the connection ended with code {}", u16::from(frame.code)),
                reason => anyhow!("the connection ended: {reason}"),
            })
        }
        Message::Close(_) => Ok(WebsocketFrameDisposition::Closed),
        Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
            Ok(WebsocketFrameDisposition::Skip)
        }
    }
}

fn ssh_identification_prefix_len(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"SSH-") {
        return None;
    }
    bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|idx| idx + 1)
}

/// Connect to the DERP relay, within `timeout`: a relay whose packets are
/// silently dropped never fails on its own, and the caller's fallback waits on
/// this (#3895).
async fn connect_derp_relay(
    target: &DerpTarget,
    secret: &StaticSecret,
    timeout: Duration,
) -> anyhow::Result<codewire_tailnet::conn::Transport> {
    tokio::time::timeout(timeout, connect_derp_transport(target, secret))
        .await
        .with_context(|| format!("connect DERP relay: timed out after {}", humantime(timeout)))?
        .context("connect DERP relay")
}

fn ssh_proxy_url(server_url: &Url, org_id: &str, environment_id: &str) -> anyhow::Result<String> {
    websocket_path_url(
        server_url,
        &format!("api/v1/organizations/{org_id}/environments/{environment_id}/ssh-proxy"),
    )
}

fn websocket_path_url(server_url: &Url, path: &str) -> anyhow::Result<String> {
    let mut url = server_url.clone();
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        "wss" | "ws" => url.scheme(),
        other => anyhow::bail!("unsupported server URL scheme {other:?}"),
    }
    .to_string();
    url.set_scheme(&scheme)
        .map_err(|_| anyhow!("set URL scheme to {scheme:?}"))?;
    let base_path = url.path().trim_end_matches('/');
    let path = path.trim_start_matches('/');
    let joined = if base_path.is_empty() {
        format!("/{path}")
    } else {
        format!("{base_path}/{path}")
    };
    url.set_path(&joined);
    url.set_query(None);
    Ok(url.into())
}

fn duration_from_env(name: &str, fallback: Duration, allow_zero: bool) -> Duration {
    let value = std::env::var(name).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return fallback;
    }
    match parse_duration(value) {
        Ok(duration) if (allow_zero || !duration.is_zero()) => duration,
        _ => fallback,
    }
}

pub fn parse_duration(value: &str) -> anyhow::Result<Duration> {
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("empty duration");
    }
    let split_at = value
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(value.len());
    if split_at == 0 {
        anyhow::bail!("duration missing number");
    }
    let amount = value[..split_at].parse::<u64>()?;
    let unit = value[split_at..].trim();
    match unit {
        "" | "s" => Ok(Duration::from_secs(amount)),
        "ms" => Ok(Duration::from_millis(amount)),
        "m" => Ok(Duration::from_secs(amount.saturating_mul(60))),
        _ => anyhow::bail!("unsupported duration unit"),
    }
}

pub fn humantime(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn two_connections_never_share_a_node_key() {
        let first = super::LocalNode::fresh();
        let second = super::LocalNode::fresh();
        assert_ne!(
            first.key, second.key,
            "a stored key would be refused to the next account"
        );
        assert_ne!(first.id, second.id);
    }

    use super::*;
    use codewire_tailnet::derp_transport::DerpTransport;
    use serde_json::json;

    #[tokio::test]
    async fn a_websocket_close_other_than_the_session_ending_says_why() {
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        let mut stdout = Vec::new();
        let ended = Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "ssh session ended".into(),
        }));
        assert_eq!(
            write_websocket_ssh_frame(&mut stdout, ended).await.unwrap(),
            WebsocketFrameDisposition::Closed
        );
        for (code, reason) in [
            (1012, "server restarting; connect again"),
            (1008, "access revoked"),
        ] {
            let close = Message::Close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            }));
            let error = write_websocket_ssh_frame(&mut stdout, close)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), format!("the connection ended: {reason}"));
        }
        let unexplained = Message::Close(Some(CloseFrame {
            code: CloseCode::from(1011),
            reason: "".into(),
        }));
        let error = write_websocket_ssh_frame(&mut stdout, unexplained)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "the connection ended with code 1011");
        assert!(stdout.is_empty());
    }

    #[tokio::test]
    async fn a_derp_relay_that_never_answers_fails_within_the_timeout() {
        // Accepts through its backlog and never answers, as a relay behind a
        // firewall that drops its traffic never does.
        let silent = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}", silent.local_addr().unwrap())).unwrap();
        let target = derp_target_from_platform_url(&url);
        let secret = StaticSecret::random_from_rng(OsRng);
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            connect_derp_relay(&target, &secret, Duration::from_millis(200)),
        )
        .await
        .expect("the connection is given up by its own timeout")
        .err()
        .expect("a silent relay doesn't connect");
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
    }

    mod coordinator_rejoin {
        use std::collections::VecDeque;
        use std::net::SocketAddr;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use codewire_proto::codewire::internal::v1::{
            CoordinateDerpMap, CoordinatePing, CoordinateRequest, CoordinateResponse,
            CoordinatorService,
        };
        use connectrpc::{
            ConnectError, InboundStream, RequestContext, ServiceResult, ServiceStream,
        };

        use super::*;
        use crate::coordinator::Error;

        /// Turns a hang into a failure; the events themselves take seconds.
        const HANG_GUARD: Duration = Duration::from_secs(60);

        /// What the fake coordinator does with one session, in order.
        #[derive(Clone, Copy, Debug)]
        enum Session {
            /// Send the DERP map, then end the stream.
            EndAfterSetup,
            /// Send the DERP map, then nothing, holding the stream open.
            Silent,
            /// Send the DERP map, ping every 15 s for 100 s, then end.
            PingThenEnd,
            /// Refuse the session, as for a revoked client.
            Refuse,
            /// Send the DERP map, then end the stream as the coordinator
            /// does once the organization's deletion started.
            DeletingAfterSetup,
            /// Refuse the session as not running: a precondition that isn't
            /// the deletion's.
            NotRunning,
            /// Send the DERP map, then end the stream as the coordinator does
            /// when a node frame fails to decode.
            InvalidNodeAfterSetup,
        }

        /// The coordinator's end of a session whose node failed to decode:
        /// invalid argument with the `INVALID_NODE` reason.
        fn invalid_node() -> ConnectError {
            let info = codewire_proto::google::rpc::ErrorInfo {
                reason: "INVALID_NODE".into(),
                domain: "codewire.sh".into(),
                ..Default::default()
            };
            ConnectError::invalid_argument("coordinator refused invalid node").with_detail(
                connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &info),
            )
        }

        /// The coordinator's end of a session in an organization being
        /// deleted: failed precondition, with the reason the API carries.
        fn deleting() -> ConnectError {
            let info = codewire_proto::google::rpc::ErrorInfo {
                reason: "ORGANIZATION_DELETING".into(),
                domain: "codewire.sh".into(),
                ..Default::default()
            };
            ConnectError::failed_precondition("organization is being deleted").with_detail(
                connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &info),
            )
        }

        #[derive(Clone)]
        struct FakeCoordinator {
            plan: Arc<Mutex<VecDeque<Session>>>,
            sessions: Arc<AtomicUsize>,
        }

        #[allow(refining_impl_trait)]
        impl CoordinatorService for FakeCoordinator {
            async fn coordinate(
                &self,
                _ctx: RequestContext,
                mut requests: InboundStream<CoordinateRequest>,
            ) -> ServiceResult<ServiceStream<CoordinateResponse>> {
                let _hello = requests.next().await;
                self.sessions.fetch_add(1, Ordering::SeqCst);
                let session = self
                    .plan
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Session::Refuse);
                match session {
                    Session::Refuse => {
                        return Err(ConnectError::permission_denied(
                            "environment access revoked",
                        ));
                    }
                    Session::NotRunning => {
                        return Err(ConnectError::failed_precondition(
                            "environment must be running",
                        ));
                    }
                    _ => {}
                }
                let (responses, response_rx) = mpsc::channel(4);
                let derp_map = CoordinateResponse {
                    msg: CoordinateDerpMap {
                        derp_map_json: br#"{"Regions":{}}"#.to_vec(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                };
                responses
                    .send(Ok(derp_map))
                    .await
                    .map_err(|_| ConnectError::internal("response stream closed"))?;
                tokio::spawn(async move {
                    // Drain the client's pings so its sends never block.
                    let drain = async { while requests.next().await.is_some() {} };
                    match session {
                        Session::EndAfterSetup | Session::Refuse | Session::NotRunning => {
                            drop(responses);
                        }
                        Session::DeletingAfterSetup => {
                            let _ = responses.send(Err(deleting())).await;
                        }
                        Session::InvalidNodeAfterSetup => {
                            let _ = responses.send(Err(invalid_node())).await;
                        }
                        Session::Silent => {
                            drain.await;
                            drop(responses);
                        }
                        Session::PingThenEnd => {
                            let pings = async {
                                for _ in 0..(100 / 15 + 1) {
                                    tokio::time::sleep(Duration::from_secs(15)).await;
                                    let ping = CoordinateResponse {
                                        msg: CoordinatePing::default().into(),
                                        ..Default::default()
                                    };
                                    if responses.send(Ok(ping)).await.is_err() {
                                        return;
                                    }
                                }
                            };
                            tokio::select! {
                                () = pings => {}
                                () = drain => {}
                            }
                        }
                    }
                });
                connectrpc::Response::stream_ok(futures_util::stream::unfold(
                    response_rx,
                    |mut receiver| async move { receiver.recv().await.map(|item| (item, receiver)) },
                ))
            }
        }

        async fn serve(plan: &[Session]) -> (FakeCoordinator, SocketAddr) {
            let coordinator = FakeCoordinator {
                plan: Arc::new(Mutex::new(plan.iter().copied().collect())),
                sessions: Arc::default(),
            };
            let router = connectrpc::Router::new().add_service(Arc::new(coordinator.clone()));
            let server = connectrpc::Server::bind("127.0.0.1:0").await.unwrap();
            let address = server.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = server.serve(router).await;
            });
            (coordinator, address)
        }

        async fn dial(address: SocketAddr) -> Result<CoordinatorPeerSession, Error> {
            CoordinatorPeerSession::connect_public_edge_grpc_with_setup_timeout(
                &format!("http://{address}"),
                "test-token",
                PrimaryCoordinateIdentity::client("org", Uuid::new_v4()),
                HANG_GUARD,
            )
            .await
        }

        async fn run(mut session: CoordinatorPeerSession) -> Result<(), Error> {
            session
                .run(CoordinatorHandlers {
                    on_peers: |_: &[Node]| {},
                    on_derp_map: |_: &Value| {},
                })
                .await
        }

        #[tokio::test]
        async fn an_ended_session_is_joined_again_until_the_coordinator_refuses() {
            let (coordinator, address) = serve(&[
                Session::EndAfterSetup,
                Session::EndAfterSetup,
                Session::Refuse,
            ])
            .await;
            let first = dial(address).await.expect("first session");
            let refusal = tokio::time::timeout(
                HANG_GUARD,
                keep_coordinator_sessions(first, || dial(address), run),
            )
            .await
            .expect("a refusal ends the rejoin loop");
            assert!(
                refusal.into_refusal().is_some(),
                "the loop returns its refusal"
            );
            assert_eq!(coordinator.sessions.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn the_organizations_deletion_ends_the_session_at_once() {
            let (coordinator, address) = serve(&[Session::DeletingAfterSetup]).await;
            let first = dial(address).await.expect("first session");
            let refusal = tokio::time::timeout(
                HANG_GUARD,
                keep_coordinator_sessions(first, || dial(address), run),
            )
            .await
            .expect("the deletion's end is a refusal")
            .into_refusal()
            .expect("the loop returns the server's refusal");
            assert_eq!(refusal.message(), "organization is being deleted");
            assert_eq!(refusal.reason(), Some("ORGANIZATION_DELETING"));
            assert_eq!(
                coordinator.sessions.load(Ordering::SeqCst),
                1,
                "never joined again"
            );
        }

        #[tokio::test]
        async fn an_invalid_node_refusal_ends_the_session_as_an_error() {
            let (coordinator, address) = serve(&[Session::InvalidNodeAfterSetup]).await;
            let first = dial(address).await.expect("first session");
            let refusal = tokio::time::timeout(
                HANG_GUARD,
                keep_coordinator_sessions(first, || dial(address), run),
            )
            .await
            .expect("an invalid node ends the rejoin loop")
            .into_refusal()
            .expect("the loop returns the server's refusal");
            assert_eq!(refusal.code(), connectrpc::ErrorCode::InvalidArgument);
            assert_eq!(refusal.message(), "coordinator refused invalid node");
            assert_eq!(refusal.reason(), Some("INVALID_NODE"));
            assert_eq!(
                coordinator.sessions.load(Ordering::SeqCst),
                1,
                "never joined again"
            );
        }

        #[tokio::test]
        async fn another_precondition_is_joined_again() {
            let (coordinator, address) =
                serve(&[Session::EndAfterSetup, Session::NotRunning, Session::Refuse]).await;
            let first = dial(address).await.expect("first session");
            let refusal = tokio::time::timeout(
                HANG_GUARD,
                keep_coordinator_sessions(first, || dial(address), run),
            )
            .await
            .expect("a refusal ends the rejoin loop")
            .into_refusal()
            .expect("the loop returns its refusal");
            assert_eq!(refusal.message(), "environment access revoked");
            assert_eq!(coordinator.sessions.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn a_session_that_hears_nothing_fails_as_silent() {
            let (_coordinator, address) = serve(&[Session::Silent]).await;
            let session = dial(address).await.expect("session");
            // Only the deadline is under test: with the real exchange done,
            // the idle runtime advances straight to it.
            tokio::time::pause();
            let error = tokio::time::timeout(Duration::from_secs(600), run(session))
                .await
                .expect("the deadline fires")
                .expect_err("a silent coordinator is an error");
            assert!(matches!(error, Error::Silent(limit) if limit == Duration::from_secs(45)));
            assert!(!error.is_refusal(), "a silent stream is joined again");
        }

        #[tokio::test]
        async fn the_coordinators_pings_keep_a_session_alive() {
            let (_coordinator, address) = serve(&[Session::PingThenEnd]).await;
            let session = dial(address).await.expect("session");
            tokio::time::pause();
            tokio::time::timeout(Duration::from_secs(600), run(session))
                .await
                .expect("the session ends")
                .expect("pings every 15 s are never silence");
        }

        #[derive(Clone)]
        struct NodeBeforeDerpMapCoordinator {
            seen_node_id: Arc<Mutex<Option<String>>>,
        }

        #[allow(refining_impl_trait)]
        impl CoordinatorService for NodeBeforeDerpMapCoordinator {
            async fn coordinate(
                &self,
                _ctx: RequestContext,
                mut requests: InboundStream<CoordinateRequest>,
            ) -> ServiceResult<ServiceStream<CoordinateResponse>> {
                let first = requests
                    .next()
                    .await
                    .ok_or_else(|| ConnectError::invalid_argument("missing hello"))??
                    .to_owned_message();
                if !matches!(
                    first.msg,
                    Some(codewire_proto::codewire::internal::v1::coordinate_request::Msg::Hello(_))
                ) {
                    return Err(ConnectError::invalid_argument("expected hello first"));
                }
                // Hold DerpMap until the pipelined CoordinateNode arrives; if
                // `with_initial_node` did not send it before waiting on setup,
                // the client's setup timeout fires instead.
                let second = requests
                    .next()
                    .await
                    .ok_or_else(|| ConnectError::invalid_argument("missing pipelined node"))??
                    .to_owned_message();
                match second.msg {
                    Some(
                        codewire_proto::codewire::internal::v1::coordinate_request::Msg::Node(node),
                    ) => {
                        *self.seen_node_id.lock().unwrap() = Some(node.id);
                    }
                    _ => return Err(ConnectError::invalid_argument("expected node second")),
                }
                let derp_map = CoordinateResponse {
                    msg: CoordinateDerpMap {
                        derp_map_json: br#"{"Regions":{"1":{"RegionID":1}}}"#.to_vec(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                };
                connectrpc::Response::stream_ok(futures_util::stream::iter(vec![Ok(derp_map)]))
            }
        }

        #[tokio::test]
        async fn initial_node_is_pipelined_before_coordinator_derp_map() {
            let seen_node_id = Arc::new(Mutex::new(None));
            let router =
                connectrpc::Router::new().add_service(Arc::new(NodeBeforeDerpMapCoordinator {
                    seen_node_id: Arc::clone(&seen_node_id),
                }));
            let server = connectrpc::Server::bind("127.0.0.1:0").await.unwrap();
            let address = server.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = server.serve(router).await;
            });

            let env_id = Uuid::new_v4();
            let node = environment_node(Uuid::new_v4());
            let mut session = CoordinatorPeerSession::connect_public_edge_grpc_with_setup_timeout(
                &format!("http://{address}"),
                "test-token",
                PrimaryCoordinateIdentity::client("org", env_id).with_initial_node(node.clone()),
                Duration::from_millis(500),
            )
            .await
            .expect("pipelined initial node unlocks DerpMap before setup timeout");
            let map = session
                .wait_for_derp_map(Duration::from_millis(500))
                .await
                .expect("DerpMap queued during setup");
            assert_eq!(map["Regions"]["1"]["RegionID"], 1);
            assert_eq!(
                seen_node_id.lock().unwrap().as_deref(),
                Some(node.id.to_string().as_str())
            );

            let unpipelined = CoordinatorPeerSession::connect_public_edge_grpc_with_setup_timeout(
                &format!("http://{address}"),
                "test-token",
                PrimaryCoordinateIdentity::client("org", env_id),
                Duration::from_millis(150),
            )
            .await;
            assert!(
                matches!(unpipelined, Err(Error::SetupTimeout(_))),
                "without initial_node the gate times out"
            );
        }

        #[tokio::test]
        async fn warm_exec_access_touch_drains_node_and_surfaces_refusal() {
            let (coordinator, address) = serve(&[Session::EndAfterSetup, Session::Refuse]).await;
            let config = crate::ClientConfig::new(format!("http://{address}")).unwrap();
            let client = CodewireClient::new(
                config,
                codewire::StaticTokenProvider::new("test-token").unwrap(),
            )
            .unwrap();
            let env_id = Uuid::new_v4().to_string();

            record_warm_exec_access(&client, "org", &env_id, Duration::from_secs(2))
                .await
                .expect("admitted warm exec touch completes");
            assert_eq!(coordinator.sessions.load(Ordering::SeqCst), 1);

            let refused = record_warm_exec_access(&client, "org", &env_id, Duration::from_secs(2))
                .await
                .expect_err("refused warm exec touch surfaces error");
            assert!(
                refused.is_some(),
                "permission_denied refusal is surfaced to the mux"
            );
            assert_eq!(coordinator.sessions.load(Ordering::SeqCst), 2);
        }
    }

    fn environment_node(id: Uuid) -> Node {
        Node {
            id,
            as_of: time::OffsetDateTime::now_utc(),
            key: NodePublic::from_raw([1; 32]),
            disco_key: DiscoPrivate::generate(&mut rand::rngs::OsRng).public(),
            preferred_derp: 1,
            derp_latency: None,
            endpoints: Vec::new(),
            addresses: vec![prefix_from_uuid(&id)],
        }
    }

    #[tokio::test]
    async fn target_peer_sent_before_the_wait_is_not_lost() {
        let id = Uuid::new_v4();
        let (tx, rx) = watch::channel(None::<Node>);
        tx.send_replace(Some(environment_node(id)));
        let peer = wait_for_target_peer(rx, Duration::from_millis(50))
            .await
            .expect("an earlier node is seen");
        assert_eq!(peer.id, id);
    }

    #[tokio::test]
    async fn target_peer_sent_during_the_wait_is_seen() {
        let id = Uuid::new_v4();
        let (tx, rx) = watch::channel(None::<Node>);
        let wait = tokio::spawn(wait_for_target_peer(rx, Duration::from_secs(5)));
        tokio::task::yield_now().await;
        tx.send_replace(Some(environment_node(id)));
        assert_eq!(wait.await.unwrap().expect("a later node is seen").id, id);
    }

    #[tokio::test]
    async fn target_peer_wait_ends_with_the_session() {
        let (tx, rx) = watch::channel(None::<Node>);
        drop(tx);
        let err = wait_for_target_peer(rx, Duration::from_secs(5))
            .await
            .expect_err("no node after the session ended");
        assert!(err.to_string().contains("session ended"), "{err}");
    }

    #[test]
    fn only_an_unasserted_path_may_fall_back_to_websocket() {
        assert!(websocket_fallback_allowed(ExpectedTransport::Any));
        for expected in [
            ExpectedTransport::DirectUdp,
            ExpectedTransport::PeerRelay,
            ExpectedTransport::DerpRelay,
        ] {
            assert!(!websocket_fallback_allowed(expected), "{expected:?}");
        }
    }

    #[test]
    fn native_shell_facade_uses_the_typed_connect_run_start() {
        let start = native_shell_start("org_123", "env_456", 121, 43);
        assert_eq!(start.org_id, "org_123");
        assert_eq!(start.environment_id, "env_456");
        assert_eq!(start.command, vec!["/bin/sh".to_string()]);
        assert!(start.allocate_tty);
        assert_eq!(start.term, "xterm-256color");
        assert_eq!((start.columns, start.rows), (121, 43));
    }

    #[test]
    fn ssh_proxy_websocket_url_preserves_platform_base_path() {
        let base = Url::parse("https://codewire.test/base").unwrap();
        assert_eq!(
            ssh_proxy_url(&base, "org_123", "env_456").unwrap(),
            "wss://codewire.test/base/api/v1/organizations/org_123/environments/env_456/ssh-proxy"
        );
    }

    #[test]
    fn ssh_identification_prefix_splits_pipelined_kexinit() {
        let pipelined = b"SSH-2.0-OpenSSH_10.3\r\n\0\0\x06\x84";

        assert_eq!(
            ssh_identification_prefix_len(pipelined),
            Some(b"SSH-2.0-OpenSSH_10.3\r\n".len())
        );
    }

    #[test]
    fn ssh_identification_prefix_waits_for_complete_line() {
        assert_eq!(ssh_identification_prefix_len(b"SSH-2.0-OpenSSH_10.3"), None);
        assert_eq!(ssh_identification_prefix_len(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn derp_map_extracts_relay_target_and_stun_nodes() {
        let map = json!({
            "Regions": {
                "1": {
                    "Nodes": [
                        {
                            "HostName": "derp.codewire.test",
                            "DERPPort": 8443,
                            "STUNPort": -1,
                            "InsecureForTests": true
                        },
                        {
                            "HostName": "stun.codewire.test",
                            "STUNOnly": true,
                            "STUNPort": 3478
                        }
                    ]
                }
            }
        });

        assert_eq!(
            derp_target_from_map(Some(&map)),
            Some(DerpTarget {
                host: "derp.codewire.test".into(),
                port: 8443,
                transport: DerpTransport::Tls { skip_verify: true },
            })
        );
        assert_eq!(
            stun_servers_from_map(Some(&map)),
            vec![StunServer {
                host: "stun.codewire.test".into(),
                port: 3478,
            }]
        );
        let diagnostic = derp_map_diagnostic(Some(&map)).unwrap();
        assert_eq!(
            (
                diagnostic.regions,
                diagnostic.derp_nodes,
                diagnostic.stun_nodes
            ),
            (1, 1, 1)
        );
    }

    #[test]
    fn ssh_transport_mode_env_matches_go_aliases() {
        for (value, mode) in [
            ("", SshTransportMode::Auto),
            ("wireguard", SshTransportMode::Tailnet),
            ("ws", SshTransportMode::WebSocket),
        ] {
            assert_eq!(SshTransportMode::parse(value).unwrap(), mode, "{value:?}");
        }
    }

    #[test]
    fn expected_transport_env_accepts_transport_ladder_names() {
        for (value, transport) in [
            ("", ExpectedTransport::Any),
            ("direct_udp", ExpectedTransport::DirectUdp),
            ("udp_relay", ExpectedTransport::PeerRelay),
            ("derp", ExpectedTransport::DerpRelay),
            ("derp_relay", ExpectedTransport::DerpRelay),
        ] {
            assert_eq!(
                expected_transport_from(value).unwrap(),
                transport,
                "{value:?}"
            );
        }
    }

    #[test]
    fn auto_transport_waits_for_direct_udp_before_relay_fallbacks() {
        assert!(preferred_transport_ready(
            ExpectedTransport::Any,
            PeerTransport::DirectUdp
        ));
        assert!(!preferred_transport_ready(
            ExpectedTransport::Any,
            PeerTransport::PeerRelay
        ));
        assert!(!preferred_transport_ready(
            ExpectedTransport::Any,
            PeerTransport::DerpRelay
        ));
    }

    #[test]
    fn ssh_dials_at_once_unless_a_transport_is_expected() {
        let configured = Duration::from_secs(7);
        assert_eq!(
            ssh_path_wait(ExpectedTransport::Any, configured),
            Duration::ZERO
        );
        for expected in [
            ExpectedTransport::DirectUdp,
            ExpectedTransport::PeerRelay,
            ExpectedTransport::DerpRelay,
        ] {
            assert_eq!(ssh_path_wait(expected, configured), configured);
        }
    }

    #[test]
    fn client_transport_does_not_wait_for_stun_before_reaching_its_peer() {
        let options = tailnet_direct_udp_options(
            NodePublic::from_raw([4; 32]),
            DiscoPrivate::generate(&mut rand::rngs::OsRng),
            vec!["127.0.0.1:3478".parse().unwrap()],
            false,
        );
        assert!(!options.stun_before_start);
        assert_eq!(options.stun_servers.len(), 1);
    }

    #[test]
    fn transport_names_use_current_ladder_terms() {
        assert_eq!(transport_name(PeerTransport::DirectUdp), "direct_udp");
        assert_eq!(transport_name(PeerTransport::PeerRelay), "udp_relay");
        assert_eq!(transport_name(PeerTransport::DerpRelay), "derp");
    }

    #[test]
    fn explicit_expected_transport_accepts_exact_ladder_step() {
        assert!(preferred_transport_ready(
            ExpectedTransport::DirectUdp,
            PeerTransport::DirectUdp
        ));
        assert!(preferred_transport_ready(
            ExpectedTransport::PeerRelay,
            PeerTransport::PeerRelay
        ));
        assert!(preferred_transport_ready(
            ExpectedTransport::DerpRelay,
            PeerTransport::DerpRelay
        ));
        assert!(!preferred_transport_ready(
            ExpectedTransport::DirectUdp,
            PeerTransport::PeerRelay
        ));
        assert!(!preferred_transport_ready(
            ExpectedTransport::PeerRelay,
            PeerTransport::DerpRelay
        ));
    }

    #[test]
    fn suppress_peer_direct_udp_clears_only_peer_endpoints() {
        let id = uuid::Uuid::new_v4();
        let node = Node {
            id,
            as_of: time::OffsetDateTime::now_utc(),
            key: NodePublic::from_raw([1; 32]),
            disco_key: DiscoPrivate::generate(&mut rand::rngs::OsRng).public(),
            preferred_derp: 1,
            derp_latency: None,
            endpoints: vec![codewire_tailnet::node::AddrPort(
                "203.0.113.36:33123".parse().unwrap(),
            )],
            addresses: vec![prefix_from_uuid(&id)],
        };

        let unchanged = maybe_suppress_peer_direct_udp(std::slice::from_ref(&node), false);
        assert_eq!(unchanged[0].endpoints.len(), 1);

        let suppressed = maybe_suppress_peer_direct_udp(std::slice::from_ref(&node), true);
        assert!(suppressed[0].endpoints.is_empty());
        assert_eq!(suppressed[0].addresses, node.addresses);
        assert_eq!(suppressed[0].key, node.key);
    }

    #[test]
    fn suppress_peer_direct_udp_env_selects_relay_only_options() {
        assert!(!suppress_peer_direct_udp(false, false));
        let enabled = tailnet_direct_udp_options(
            NodePublic::from_raw([2; 32]),
            DiscoPrivate::generate(&mut rand::rngs::OsRng),
            Vec::new(),
            false,
        );
        assert!(enabled.peer_direct_udp_enabled);
        assert!(enabled.public_peer_endpoints_only);

        assert!(suppress_peer_direct_udp(false, true));
        assert!(!suppress_peer_direct_udp(true, true));
        let relay_only = tailnet_direct_udp_options(
            NodePublic::from_raw([3; 32]),
            DiscoPrivate::generate(&mut rand::rngs::OsRng),
            Vec::new(),
            suppress_peer_direct_udp(false, true),
        );
        assert!(!relay_only.peer_direct_udp_enabled);
    }
}
