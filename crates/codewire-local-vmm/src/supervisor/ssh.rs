//! SSH to a local environment (#3025). The supervisor terminates SSH for one
//! stream on its owner-only socket and runs the stream's sessions through the
//! environment's own daemon, so nothing listens for SSH anywhere and the guest
//! supplies no trust material. Each environment has one host key, kept with
//! the supervisor's state; `GetEnvironmentHostKey` serves its public half.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use codewire_daemon_proto::platform_listeners;
use codewire_workspace_access::daemon::{DaemonForwardDialer, DaemonSessionClient};
use codewire_workspace_access::daemon_access::{
    HostKeyStore, daemon_ssh_server_config, public_key_line,
};
use codewire_workspace_access::scp::DaemonScpRunner;
use codewire_workspace_access::session_attach::{DaemonSessionAttachRunner, SessionAttachRunner};
use codewire_workspace_access::sftp::DaemonSftpRunner;
use codewire_workspace_access::ssh::{
    DaemonBackedSshRunner, ForwardDialError, ForwardDialer, ForwardIo, ForwardTarget,
    WorkspaceSshHandler,
};
use futures::{Stream, StreamExt as _};
use ssh_key::PrivateKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};
use uuid::Uuid;

use crate::control::v1;
use crate::control::v1::ssh_stream_frame::Frame;
use crate::supervisor_store::{OperationKind, OperationRecord};

/// Under the supervisor root: one owner-only directory per environment.
const HOST_KEY_DIRECTORY: &str = "ssh-host-keys";
/// Open SSH streams, per environment and for every environment together.
const MAX_STREAMS_PER_ENVIRONMENT: usize = 8;
const MAX_STREAMS: usize = 64;
/// Open remote streams, which a host's tailnet peer opens for clients on an
/// environment's tailnet (#3609, slice 3), apart from the owner's, so remote
/// connections never use up the owner's local ones. Provisional until one
/// VS Code window's peak on a host VM is measured in slice 3's walk.
const MAX_REMOTE_STREAMS_PER_ENVIRONMENT: usize = 16;
const MAX_REMOTE_STREAMS: usize = 64;
/// A remote connection that sends nothing for this long ends; keepalive
/// answers count, so a live client is never ended.
const REMOTE_INACTIVITY: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// A remote connection must authenticate within this, so a client that stalls
/// its key exchange doesn't hold a remote slot until the inactivity timeout.
const REMOTE_HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(30);
/// The largest SSH frame sent to the client, and the in-memory pipe and frame
/// queue behind it: a stream's memory stays bounded whatever its peer does.
const FRAME_BYTES: usize = 32 * 1024;
const PIPE_BYTES: usize = 64 * 1024;
const QUEUED_FRAMES: usize = 8;
/// How long a disconnect has to reach the client once the VM stops.
const DISCONNECT_FLUSH: std::time::Duration = std::time::Duration::from_secs(2);
/// Exec requests run `<shell> -c <command>`, as sshd runs them through the
/// login shell: the workspace's own shell, or `/bin/sh` from a daemon older
/// than its report.
const FALLBACK_EXEC_SHELL: &str = "/bin/sh";

pub(super) type SshFrames =
    Pin<Box<dyn Stream<Item = Result<v1::SshStreamFrame, Status>> + Send + 'static>>;

/// Every environment's host key. Generated on first use and kept owner-only
/// with the supervisor's state, it stays the same for every boot until the
/// environment is deleted; a recreated environment has a new UUID and so a
/// new key. One lock serializes generation, so the stream and
/// `GetEnvironmentHostKey`, which an SSH client asks at the same moment, never
/// make two keys.
pub(super) struct HostKeys {
    root: PathBuf,
    lock: Mutex<()>,
}

impl HostKeys {
    pub(super) fn new(supervisor_root: &Path) -> Self {
        Self {
            root: supervisor_root.join(HOST_KEY_DIRECTORY),
            lock: Mutex::new(()),
        }
    }

    pub(super) fn private(&self, environment_id: Uuid) -> io::Result<PrivateKey> {
        let _generation = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        HostKeyStore::new(self.directory(environment_id)).for_generation(1)
    }

    /// The public key line `KnownHostsCommand` prints: `ssh-ed25519 <base64>`.
    pub(super) fn public_line(&self, environment_id: Uuid) -> io::Result<String> {
        self.private(environment_id)
            .map(|key| public_key_line(&key))
    }

    fn directory(&self, environment_id: Uuid) -> PathBuf {
        host_key_directory(&self.root, environment_id)
    }
}

/// Forget a deleted environment's host key; best effort.
pub(super) fn remove_host_key(supervisor_root: &Path, environment_id: Uuid) {
    let _ = std::fs::remove_dir_all(host_key_directory(
        &supervisor_root.join(HOST_KEY_DIRECTORY),
        environment_id,
    ));
}

fn host_key_directory(keys: &Path, environment_id: Uuid) -> PathBuf {
    keys.join(environment_id.to_string())
}

/// Open streams, bounded per environment and in total, so no peer can
/// exhaust the supervisor every environment shares. The owner's streams and
/// remote ones are counted apart, each against its own bounds.
#[derive(Default)]
pub(super) struct SshStreams {
    /// Keyed by environment and whether the streams are remote.
    open: Mutex<HashMap<(Uuid, bool), usize>>,
}

impl SshStreams {
    pub(super) fn admit(
        self: &Arc<Self>,
        environment_id: Uuid,
        remote: bool,
    ) -> Result<SshStreamPermit, Status> {
        let (most_here, most) = if remote {
            (MAX_REMOTE_STREAMS_PER_ENVIRONMENT, MAX_REMOTE_STREAMS)
        } else {
            (MAX_STREAMS_PER_ENVIRONMENT, MAX_STREAMS)
        };
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = open
            .iter()
            .filter(|((_, kind), _)| *kind == remote)
            .map(|(_, count)| count)
            .sum();
        let here = open.get(&(environment_id, remote)).copied().unwrap_or(0);
        if total >= most || here >= most_here {
            return Err(Status::resource_exhausted(if remote {
                "too many remote SSH connections to this host's environments are open; close one and retry"
            } else {
                "too many SSH connections to local environments are open; close one and retry"
            }));
        }
        *open.entry((environment_id, remote)).or_default() += 1;
        Ok(SshStreamPermit {
            streams: Arc::clone(self),
            environment_id,
            remote,
        })
    }
}

/// One admitted stream; dropping it frees its place.
pub(super) struct SshStreamPermit {
    streams: Arc<SshStreams>,
    environment_id: Uuid,
    remote: bool,
}

impl Drop for SshStreamPermit {
    fn drop(&mut self) {
        let mut open = self
            .streams
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (self.environment_id, self.remote);
        if let Some(count) = open.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&key);
            }
        }
    }
}

/// Parsed opening frame of an SSH stream RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OpenedSshStream {
    pub(super) environment_id: Uuid,
    pub(super) remote: bool,
    pub(super) session_environment_id: Uuid,
}

fn parse_open(open: v1::SshStreamOpen) -> Result<OpenedSshStream, Status> {
    let environment_id = Uuid::parse_str(&open.environment_id)
        .map_err(|_| Status::invalid_argument("the SSH stream names an invalid environment"))?;
    let session_environment_id = if open.session_environment_id.is_empty() {
        environment_id
    } else if !open.remote {
        return Err(Status::invalid_argument(
            "a local SSH stream may not set a separate session environment",
        ));
    } else {
        Uuid::parse_str(&open.session_environment_id).map_err(|_| {
            Status::invalid_argument("the SSH stream names an invalid session environment")
        })?
    };
    Ok(OpenedSshStream {
        environment_id,
        remote: open.remote,
        session_environment_id,
    })
}

/// The environment from a stream's first frame, which must open it, whether
/// the stream is remote, and the environment UUID `session@codewire.sh` checks.
pub(super) async fn opened_environment(
    inbound: &mut Streaming<v1::SshStreamFrame>,
) -> Result<OpenedSshStream, Status> {
    match inbound.message().await? {
        Some(v1::SshStreamFrame {
            frame: Some(Frame::Open(open)),
        }) => parse_open(open),
        _ => Err(Status::invalid_argument(
            "an SSH stream opens with its environment",
        )),
    }
}

/// A daemon client over the environment's admitted daemon access.
pub(super) async fn daemon_client(access: v1::DaemonAccess) -> Result<DaemonSessionClient, Status> {
    crate::guest_loopback::connect_daemon_access(access)
        .await
        .map_err(|_| Status::unavailable("local environment daemon is unavailable"))
}

/// What the environment's daemon offers the SSH server.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DaemonFeatures {
    exec_shell: String,
    /// SFTP and SCP only where file operations act as the workload user, so
    /// a transfer never leaves root-owned files in the workspace.
    file_transfer: bool,
    /// Port forwarding only where the daemon connects inside the workload's
    /// network namespace; a dial from here would reach the host.
    forwarding: bool,
    /// Unix-socket forwards only where the daemon connects from a workload
    /// process (#5608); a connect from here would reach the host's sockets.
    socket_forwarding: bool,
}

impl DaemonFeatures {
    pub(super) async fn read(daemon: &DaemonSessionClient) -> Self {
        daemon
            .capabilities()
            .await
            .map(Self::from_capabilities)
            .unwrap_or_else(|_| Self::from_capabilities(Default::default()))
    }

    fn from_capabilities(
        response: codewire_daemon_proto::daemon::v1::GetCapabilitiesResponse,
    ) -> Self {
        Self {
            exec_shell: Some(response.default_shell)
                .filter(|shell| shell.starts_with('/'))
                .unwrap_or_else(|| FALLBACK_EXEC_SHELL.to_owned()),
            file_transfer: response.capabilities.iter().any(|capability| {
                capability == codewire_daemon_proto::DAEMON_CAPABILITY_WORKLOAD_FILES
            }),
            forwarding: response.capabilities.iter().any(|capability| {
                capability == codewire_daemon_proto::DAEMON_CAPABILITY_FORWARD_TCP
            }),
            socket_forwarding: response.capabilities.iter().any(|capability| {
                capability == codewire_daemon_proto::DAEMON_CAPABILITY_FORWARD_UNIX
            }),
        }
    }
}

/// Refuses every forward from a VM whose runtime predates `ForwardTcp`.
struct OlderRuntime;

#[async_trait::async_trait]
impl ForwardDialer for OlderRuntime {
    async fn dial(&self, _target: &ForwardTarget) -> Result<Box<dyn ForwardIo>, ForwardDialError> {
        Err(ForwardDialError::Prohibited(
            "this local VM's runtime predates port forwarding; a local VM created with \
             this cw has it"
                .into(),
        ))
    }
}

/// Whether `operation` stops or replaces the environment's VM, which ends the
/// environment's SSH streams.
fn replaces_vm(operation: &OperationRecord, environment_id: Uuid) -> bool {
    operation.environment_id == Some(environment_id)
        && matches!(
            operation.kind,
            OperationKind::Stop
                | OperationKind::Restart
                | OperationKind::UpdateWorkspace
                | OperationKind::RollbackWorkspace
                | OperationKind::UpdateEnvironmentSources
                | OperationKind::GrowDisk
                | OperationKind::Delete
        )
}

/// Serve SSH over `inbound` and the returned frames until the client or the
/// server ends the connection, or an operation stops or replaces the VM. SFTP
/// and SCP are offered only by a daemon whose file operations act as the
/// workload user, and port forwarding only by one that connects inside the
/// workload's network namespace.
#[cfg(test)]
pub(super) fn serve(
    daemon: DaemonSessionClient,
    features: DaemonFeatures,
    host_key: PrivateKey,
    inbound: impl Stream<Item = Result<v1::SshStreamFrame, Status>> + Send + Unpin + 'static,
    operations: broadcast::Receiver<OperationRecord>,
    opened: OpenedSshStream,
    permit: SshStreamPermit,
) -> SshFrames {
    serve_with_activity(
        daemon, features, host_key, inbound, operations, opened, permit, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_with_activity(
    daemon: DaemonSessionClient,
    features: DaemonFeatures,
    host_key: PrivateKey,
    mut inbound: impl Stream<Item = Result<v1::SshStreamFrame, Status>> + Send + Unpin + 'static,
    mut operations: broadcast::Receiver<OperationRecord>,
    opened: OpenedSshStream,
    permit: SshStreamPermit,
    on_activity: Option<Arc<dyn Fn() + Send + Sync>>,
) -> SshFrames {
    let environment_id = opened.environment_id;
    let (outbound, frames) = mpsc::channel(QUEUED_FRAMES);
    let (server_side, client_side) = tokio::io::duplex(PIPE_BYTES);
    let (mut from_server, mut to_server) = tokio::io::split(client_side);
    let mut config = daemon_ssh_server_config(host_key);
    let remote = permit.remote;
    if remote {
        config.inactivity_timeout = Some(REMOTE_INACTIVITY);
    }
    let (authenticated, mut authenticated_rx) = tokio::sync::watch::channel(false);
    let config = Arc::new(config);
    let runner = Arc::new(DaemonBackedSshRunner::new(daemon.clone()));
    // Durable sessions over SSH, as a hosted environment serves them (#3827):
    // `cw shell` and `cw attach` keep a session across reconnects.
    let sessions: Arc<dyn SessionAttachRunner> = Arc::new(DaemonSessionAttachRunner::new(
        daemon.credential_client(),
        opened.session_environment_id.to_string(),
    ));
    let dialer: Arc<dyn ForwardDialer> = if features.forwarding {
        Arc::new(DaemonForwardDialer::new(daemon.clone()).with_unix(features.socket_forwarding))
    } else {
        Arc::new(OlderRuntime)
    };
    let handler = if features.file_transfer {
        WorkspaceSshHandler::with_file_protocols(
            runner,
            Some(Arc::new(DaemonSftpRunner::new(daemon.clone()))),
            Some(Arc::new(DaemonScpRunner::new(daemon))),
        )
    } else {
        WorkspaceSshHandler::new(runner)
    }
    .with_exec_shell(features.exec_shell)
    .with_session_attach(sessions)
    // The guest daemon serves its API on vsock, so no workload port is its.
    .with_port_forwarding(dialer, Arc::new(platform_listeners(None)))
    .with_authenticated(authenticated);
    tokio::spawn(async move {
        let _permit = permit;
        let (handle_tx, mut handle_rx) = tokio::sync::oneshot::channel();
        let session = async move {
            if let Ok(session) = russh::server::run_stream(config, server_side, handler).await {
                let _ = handle_tx.send(session.handle());
                let _ = session.await;
            }
        };
        // Everything the server writes reaches the client before the stream
        // ends: the server side closes when its session ends.
        let egress_activity = on_activity.clone();
        let egress = async move {
            let mut buffer = vec![0; FRAME_BYTES];
            loop {
                match from_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if let Some(note) = egress_activity.as_ref() {
                            note();
                        }
                        let frame = v1::SshStreamFrame {
                            frame: Some(Frame::Data(buffer[..read].to_vec())),
                        };
                        if outbound.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };
        let ingress_activity = on_activity;
        let ingress = async move {
            while let Some(Ok(frame)) = inbound.next().await {
                // Only data follows the opening frame.
                let Some(Frame::Data(bytes)) = frame.frame else {
                    break;
                };
                if let Some(note) = ingress_activity.as_ref() {
                    note();
                }
                if to_server.write_all(&bytes).await.is_err() {
                    break;
                }
            }
            let _ = to_server.shutdown().await;
        };
        let replaced = async move {
            loop {
                match operations.recv().await {
                    Ok(operation) if replaces_vm(&operation, environment_id) => break,
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
                }
            }
        };
        let handshake = async move {
            let authenticates = authenticated_rx.wait_for(|authenticated| *authenticated);
            if !remote
                || tokio::time::timeout(REMOTE_HANDSHAKE, authenticates)
                    .await
                    .is_ok()
            {
                std::future::pending::<()>().await;
            }
        };
        let mut transport = std::pin::pin!(async { tokio::join!(session, egress) });
        tokio::select! {
            _ = &mut transport => return,
            _ = ingress => return,
            () = handshake => return,
            _ = replaced => {}
        }
        // The VM is stopping or being replaced: tell the client why, so it
        // ends the connection instead of waiting on a session that is gone.
        if let Ok(handle) = handle_rx.try_recv() {
            let _ = handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "the local environment stopped".to_owned(),
                    String::new(),
                )
                .await;
        }
        let _ = tokio::time::timeout(DISCONNECT_FLUSH, transport).await;
    });
    Box::pin(ReceiverStream::new(frames))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use codewire_daemon::execution::ProcessExecution;
    use codewire_daemon::local_transport::{local_transport, with_local_connections};
    use codewire_daemon::{Config, DaemonAuthToken, serve_grpc_with_incoming};
    use russh::{ChannelMsg, client};
    use tokio::time::timeout;

    use super::*;

    const TOKEN: &str = "synthetic-ssh-stream-daemon-token";

    fn test_operation(kind: OperationKind, environment_id: Uuid) -> OperationRecord {
        OperationRecord {
            operation_id: Uuid::new_v4(),
            request_id: Uuid::new_v4(),
            environment_id: Some(environment_id),
            kind,
            phase: crate::supervisor_store::OperationPhase::Intent,
            checkpoint: 0,
            payload: serde_json::json!({}),
            result: None,
            error_code: None,
            created_unix_ms: 0,
            updated_unix_ms: 0,
        }
    }

    /// A real daemon, reached only over its in-process transport, as a local
    /// VM's daemon is reached over hybrid vsock.
    async fn in_process_daemon(temp: &Path) -> DaemonSessionClient {
        let workspace_root = temp.join("workspace");
        let home_root = temp.join("home");
        std::fs::create_dir_all(&workspace_root).unwrap();
        std::fs::create_dir_all(&home_root).unwrap();
        let config = Config {
            interception: None,
            listen_addr: "in-process".into(),
            workspace_root,
            home_root,
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: DaemonAuthToken::new(TOKEN).unwrap(),
            process_execution: ProcessExecution::Native,
            credential_bridge: None,
            host: None,
            launch_projection: None,
            managed_credential_clients: Default::default(),
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        };
        let (connector, local) = local_transport();
        let network = tokio_stream::empty::<io::Result<tokio::net::TcpStream>>();
        tokio::spawn(async move {
            let _ = serve_grpc_with_incoming(
                config,
                with_local_connections(network, local),
                std::future::pending(),
            )
            .await;
        });
        DaemonSessionClient::connect_local(connector, DaemonAuthToken::new(TOKEN).unwrap())
            .await
            .unwrap()
    }

    /// Checks the server presents exactly the environment's stored key.
    struct ExpectKey(ssh_key::PublicKey);

    impl client::Handler for ExpectKey {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(matches!(
                key,
                russh::keys::PublicKeyOrCertificate::PublicKey { key, .. }
                    if key.key_data() == self.0.key_data()
            ))
        }
    }

    /// An SSH client connected to [`serve`] over the frames the RPC carries.
    /// Like `cw` as a ProxyCommand, the bridge keeps the client's input open
    /// after the stream ends: only an SSH disconnect closes the client.
    struct Connected {
        client: client::Handle<ExpectKey>,
        stream_ended: tokio::sync::oneshot::Receiver<()>,
    }

    async fn connect(
        daemon: DaemonSessionClient,
        host_key: PrivateKey,
        operations: broadcast::Receiver<OperationRecord>,
        environment: Uuid,
        permit: SshStreamPermit,
    ) -> Connected {
        let opened = OpenedSshStream {
            environment_id: environment,
            remote: permit.remote,
            session_environment_id: environment,
        };
        connect_opened(daemon, host_key, operations, opened, permit).await
    }

    async fn connect_opened(
        daemon: DaemonSessionClient,
        host_key: PrivateKey,
        operations: broadcast::Receiver<OperationRecord>,
        opened: OpenedSshStream,
        permit: SshStreamPermit,
    ) -> Connected {
        let expected = host_key.public_key().clone();
        let (inbound_tx, inbound_rx) = mpsc::channel(8);
        let features = DaemonFeatures::read(&daemon).await;
        let mut frames = serve(
            daemon,
            features,
            host_key,
            ReceiverStream::new(inbound_rx),
            operations,
            opened,
            permit,
        );
        let (client_io, bridge) = tokio::io::duplex(PIPE_BYTES);
        let (mut from_client, mut to_client) = tokio::io::split(bridge);
        let (ended, stream_ended) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let upstream = async move {
                let mut buffer = vec![0; FRAME_BYTES];
                while let Ok(read @ 1..) = from_client.read(&mut buffer).await {
                    let frame = v1::SshStreamFrame {
                        frame: Some(Frame::Data(buffer[..read].to_vec())),
                    };
                    if inbound_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
            };
            let downstream = async move {
                while let Some(Ok(frame)) = frames.next().await {
                    if let Some(Frame::Data(bytes)) = frame.frame
                        && to_client.write_all(&bytes).await.is_err()
                    {
                        break;
                    }
                }
                let _ = ended.send(());
                std::future::pending::<()>().await;
                drop(to_client);
            };
            tokio::join!(upstream, downstream);
        });
        let mut client = client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            ExpectKey(expected),
        )
        .await
        .expect("SSH handshake with the environment's host key");
        assert!(matches!(
            client.authenticate_none("codewire").await.unwrap(),
            client::AuthResult::Success
        ));
        Connected {
            client,
            stream_ended,
        }
    }

    async fn exec(client: &client::Handle<ExpectKey>, command: &str) -> (Vec<u8>, Option<u32>) {
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .exec(true, command.as_bytes().to_vec())
            .await
            .unwrap();
        let mut stdout = Vec::new();
        let mut exit = None;
        timeout(Duration::from_secs(20), async {
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("exec finishes");
        (stdout, exit)
    }

    /// Durable sessions attach over SSH, as a hosted environment serves
    /// them, so `cw shell` and `cw attach` work over the tailnet (#3609), on
    /// a remote stream as on the owner's.
    #[tokio::test]
    async fn an_ssh_stream_offers_durable_sessions() {
        let temp = tempfile::tempdir().unwrap();
        let daemon = in_process_daemon(temp.path()).await;
        let keys = HostKeys::new(temp.path());
        let environment = Uuid::new_v4();
        let streams = Arc::new(SshStreams::default());
        let (operations, _) = broadcast::channel(16);
        let connected = connect(
            daemon,
            keys.private(environment).unwrap(),
            operations.subscribe(),
            environment,
            streams.admit(environment, true).unwrap(),
        )
        .await;
        let mut sessions = connected.client.channel_open_session().await.unwrap();
        sessions
            .request_subsystem(true, "session@codewire.sh")
            .await
            .unwrap();
        assert!(matches!(sessions.wait().await, Some(ChannelMsg::Success)));
    }

    #[tokio::test]
    async fn an_ssh_stream_runs_commands_through_the_daemon_with_the_environments_key() {
        let temp = tempfile::tempdir().unwrap();
        let daemon = in_process_daemon(temp.path()).await;
        let keys = HostKeys::new(temp.path());
        let environment = Uuid::new_v4();
        let streams = Arc::new(SshStreams::default());
        let (operations, _) = broadcast::channel(16);
        let connected = connect(
            daemon,
            keys.private(environment).unwrap(),
            operations.subscribe(),
            environment,
            streams.admit(environment, false).unwrap(),
        )
        .await;

        // A PTY session's output is the program's own.
        let mut pty = connected.client.channel_open_session().await.unwrap();
        pty.request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
        pty.exec(true, b"printf ready".to_vec()).await.unwrap();
        let mut output = Vec::new();
        timeout(Duration::from_secs(20), async {
            while let Some(message) = pty.wait().await {
                match message {
                    ChannelMsg::Data { data } => output.extend_from_slice(&data),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("the PTY session finishes");
        assert_eq!(
            String::from_utf8_lossy(&output).trim_end(),
            "ready",
            "{output:?}"
        );

        // A command line runs through the shell: pipes and variables work.
        let (stdout, exit) = exec(&connected.client, "printf '%s' \"$((6 * 7))\" | tr 4 x").await;
        assert_eq!((stdout.as_slice(), exit), (&b"x2"[..], Some(0)));

        // This daemon's file operations act as the workload user, so SFTP is
        // offered.
        let mut sftp = connected.client.channel_open_session().await.unwrap();
        sftp.request_subsystem(true, "sftp").await.unwrap();
        assert!(matches!(sftp.wait().await, Some(ChannelMsg::Success)));

        // A forward reaches a loopback service through the daemon, which
        // makes the connection; both directions half-close as TCP does.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            stream.write_all(&received).await.unwrap();
        });
        let mut forward = connected
            .client
            .channel_open_direct_tcpip("127.0.0.1", echo_port.into(), "127.0.0.1", 40_000)
            .await
            .expect("the forward opens");
        forward.data(&b"through the daemon"[..]).await.unwrap();
        forward.eof().await.unwrap();
        let mut echoed = Vec::new();
        timeout(Duration::from_secs(20), async {
            while let Some(message) = forward.wait().await {
                match message {
                    ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("the forward finishes");
        assert_eq!(echoed, b"through the daemon");
        // A platform listener, such as the credential bridge, is refused.
        let bridge = connected
            .client
            .channel_open_direct_tcpip(
                "127.0.0.1",
                codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT.into(),
                "127.0.0.1",
                40_001,
            )
            .await;
        assert!(
            matches!(bridge, Err(russh::Error::ChannelOpenFailure(_))),
            "the credential bridge port is refused"
        );

        // A Unix socket forward reaches a socket through the daemon's
        // `ForwardUnix` (#5608). A guest daemon only ever runs on Linux; built
        // for another host, as this test's daemon is on a Mac, it refuses
        // every socket forward.
        let sockets = tempfile::tempdir().unwrap();
        let socket = sockets.path().join("echo.sock");
        let echo = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            stream.write_all(&received).await.unwrap();
        });
        let opened = connected
            .client
            .channel_open_direct_streamlocal(socket.to_str().unwrap())
            .await;
        if cfg!(target_os = "linux") {
            let mut forward = opened.expect("the socket forward opens");
            forward.data(&b"through a socket"[..]).await.unwrap();
            forward.eof().await.unwrap();
            let mut echoed = Vec::new();
            timeout(Duration::from_secs(20), async {
                while let Some(message) = forward.wait().await {
                    match message {
                        ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
                        ChannelMsg::Eof | ChannelMsg::Close => break,
                        _ => {}
                    }
                }
            })
            .await
            .expect("the socket forward finishes");
            assert_eq!(echoed, b"through a socket");
        } else {
            assert!(
                matches!(opened, Err(russh::Error::ChannelOpenFailure(_))),
                "a daemon built for another host refuses socket forwards"
            );
        }

        // Another operation on the VM, such as a host-port change, leaves the
        // stream open; a stop ends it and frees its place.
        let mut ports = test_operation(OperationKind::UpdateHostPorts, environment);
        operations.send(ports.clone()).unwrap();
        ports.kind = OperationKind::Stop;
        let (stdout, _) = exec(&connected.client, "echo still").await;
        assert_eq!(stdout, b"still\n");
        operations.send(ports).unwrap();
        timeout(Duration::from_secs(10), connected.stream_ended)
            .await
            .expect("a stop ends the stream")
            .unwrap();
        // The client was told: its connection is closed, not left waiting on
        // input that stays open.
        timeout(Duration::from_secs(10), async {
            while !connected.client.is_closed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the client learns the environment stopped");
        timeout(Duration::from_secs(10), async {
            while !streams.open.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the stream's place is freed");
    }

    #[tokio::test]
    async fn an_older_runtime_refuses_forwards_with_a_reason() {
        let target = ForwardTarget::local("localhost", 8080, &platform_listeners(None)).unwrap();
        let Err(ForwardDialError::Prohibited(reason)) = OlderRuntime.dial(&target).await else {
            panic!("an older runtime refuses");
        };
        assert!(reason.contains("predates port forwarding"), "{reason}");
        let Err(ForwardDialError::Prohibited(reason)) = OlderRuntime
            .dial_unix(Path::new("/home/codewire/rex.sock"))
            .await
        else {
            panic!("an older runtime forwarded a socket");
        };
        assert!(reason.contains("does not forward Unix sockets"), "{reason}");
    }

    #[test]
    fn an_older_daemon_offers_no_file_transfer_or_forwarding_and_runs_lines_through_sh() {
        use codewire_daemon_proto::daemon::v1::GetCapabilitiesResponse;
        assert_eq!(
            DaemonFeatures::from_capabilities(GetCapabilitiesResponse {
                capabilities: vec!["files.v1".into(), "exec.v1".into()],
                ..Default::default()
            }),
            DaemonFeatures {
                exec_shell: "/bin/sh".into(),
                file_transfer: false,
                forwarding: false,
                socket_forwarding: false,
            }
        );
        assert_eq!(
            DaemonFeatures::from_capabilities(GetCapabilitiesResponse {
                capabilities: vec![
                    codewire_daemon_proto::DAEMON_CAPABILITY_WORKLOAD_FILES.into(),
                    codewire_daemon_proto::DAEMON_CAPABILITY_FORWARD_TCP.into(),
                    codewire_daemon_proto::DAEMON_CAPABILITY_FORWARD_UNIX.into(),
                ],
                default_shell: "/usr/bin/zsh".into(),
                ..Default::default()
            }),
            DaemonFeatures {
                exec_shell: "/usr/bin/zsh".into(),
                file_transfer: true,
                forwarding: true,
                socket_forwarding: true,
            }
        );
        // Only an absolute shell is used.
        assert_eq!(
            DaemonFeatures::from_capabilities(GetCapabilitiesResponse {
                default_shell: "zsh".into(),
                ..Default::default()
            })
            .exec_shell,
            "/bin/sh"
        );
    }

    #[test]
    fn an_environment_keeps_one_host_key_until_it_is_removed() {
        let root = tempfile::tempdir().unwrap();
        let keys = HostKeys::new(root.path());
        let environment = Uuid::new_v4();
        let first = keys.public_line(environment).unwrap();
        assert!(first.starts_with("ssh-ed25519 "), "{first}");
        assert_eq!(keys.public_line(environment).unwrap(), first);
        assert_eq!(
            public_key_line(&keys.private(environment).unwrap()),
            first,
            "the stream serves the key KnownHostsCommand prints"
        );
        assert_ne!(keys.public_line(Uuid::new_v4()).unwrap(), first);
        remove_host_key(root.path(), environment);
        assert_ne!(keys.public_line(environment).unwrap(), first);
    }

    #[test]
    fn concurrent_first_uses_make_one_key() {
        let root = tempfile::tempdir().unwrap();
        let keys = Arc::new(HostKeys::new(root.path()));
        let environment = Uuid::new_v4();
        let lines = (0..8)
            .map(|_| {
                let keys = Arc::clone(&keys);
                std::thread::spawn(move || keys.public_line(environment).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    #[test]
    fn streams_are_bounded_per_environment_and_in_total() {
        let streams = Arc::new(SshStreams::default());
        let environment = Uuid::new_v4();
        let mut held = (0..MAX_STREAMS_PER_ENVIRONMENT)
            .map(|_| streams.admit(environment, false).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            streams.admit(environment, false).err().unwrap().code(),
            tonic::Code::ResourceExhausted
        );
        held.pop();
        held.push(streams.admit(environment, false).unwrap());
        while held.len() < MAX_STREAMS {
            held.push(streams.admit(Uuid::new_v4(), false).unwrap());
        }
        assert_eq!(
            streams.admit(Uuid::new_v4(), false).err().unwrap().code(),
            tonic::Code::ResourceExhausted
        );
        held.clear();
        assert!(streams.open.lock().unwrap().is_empty());
    }

    /// Whether the server granted the request just sent on `channel`.
    async fn granted(channel: &mut russh::Channel<client::Msg>) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while let Ok(Some(message)) = tokio::time::timeout_at(deadline, channel.wait()).await {
            match message {
                ChannelMsg::Success => return true,
                ChannelMsg::Failure => return false,
                _ => {}
            }
        }
        false
    }

    /// What the stream answers to each kind of request a client can make,
    /// with a local forward to `forward_port`.
    async fn answers(
        client: &client::Handle<ExpectKey>,
        forward_port: u16,
    ) -> Vec<(&'static str, bool)> {
        let mut answered = Vec::new();
        for subsystem in ["session@codewire.sh", "sftp", "unknown@codewire.sh"] {
            let mut channel = client.channel_open_session().await.unwrap();
            channel.request_subsystem(true, subsystem).await.unwrap();
            answered.push((subsystem, granted(&mut channel).await));
        }
        let mut channel = client.channel_open_session().await.unwrap();
        channel.agent_forward(true).await.unwrap();
        answered.push(("agent forwarding", granted(&mut channel).await));
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_x11(true, false, "MIT-MAGIC-COOKIE-1", "00", 0)
            .await
            .unwrap();
        answered.push(("X11 forwarding", granted(&mut channel).await));
        let reverse = timeout(Duration::from_secs(5), client.tcpip_forward("127.0.0.1", 0))
            .await
            .expect("reverse forwarding is answered");
        answered.push(("reverse forwarding", reverse.is_ok()));
        let forward = timeout(
            Duration::from_secs(5),
            client.channel_open_direct_tcpip("127.0.0.1", forward_port.into(), "127.0.0.1", 40_000),
        )
        .await
        .expect("a local forward is answered");
        answered.push(("local forwarding", forward.is_ok()));
        answered
    }

    /// A remote stream offers exactly what the owner's does: the same
    /// subsystems and forwarding, and the same refusals. Its mark selects a
    /// budget, not a set of operations (#3609, slice 3).
    #[tokio::test]
    async fn a_remote_stream_answers_every_request_as_the_owners_does() {
        let temp = tempfile::tempdir().unwrap();
        let daemon = in_process_daemon(temp.path()).await;
        let keys = HostKeys::new(temp.path());
        let environment = Uuid::new_v4();
        let streams = Arc::new(SshStreams::default());
        let (operations, _) = broadcast::channel(16);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let mut seen = Vec::new();
        for remote in [false, true] {
            let connected = connect(
                daemon.clone(),
                keys.private(environment).unwrap(),
                operations.subscribe(),
                environment,
                streams.admit(environment, remote).unwrap(),
            )
            .await;
            seen.push(answers(&connected.client, port).await);
        }
        assert_eq!(
            seen[0], seen[1],
            "the owner's answers, then a remote stream's"
        );
        assert_eq!(
            seen[0],
            [
                ("session@codewire.sh", true),
                ("sftp", true),
                ("unknown@codewire.sh", false),
                ("agent forwarding", false),
                ("X11 forwarding", false),
                ("reverse forwarding", false),
                ("local forwarding", true),
            ]
        );
    }

    /// A remote client that never finishes its handshake ends at the deadline
    /// and frees its slot, so stalled key exchanges can't hold the remote
    /// budget for the inactivity timeout. The owner's own stream has no such
    /// deadline, and an authenticated remote one outlives it.
    #[tokio::test]
    async fn a_remote_stream_that_never_authenticates_ends_at_the_deadline() {
        let temp = tempfile::tempdir().unwrap();
        let daemon = in_process_daemon(temp.path()).await;
        let keys = HostKeys::new(temp.path());
        let environment = Uuid::new_v4();
        let streams = Arc::new(SshStreams::default());
        let (operations, _) = broadcast::channel(16);
        let mut authenticated = connect(
            daemon.clone(),
            keys.private(environment).unwrap(),
            operations.subscribe(),
            environment,
            streams.admit(environment, true).unwrap(),
        )
        .await;
        let stalled = |remote: bool, features| {
            let (input, inbound) = mpsc::channel(8);
            let frames = serve(
                daemon.clone(),
                features,
                keys.private(environment).unwrap(),
                ReceiverStream::new(inbound),
                operations.subscribe(),
                OpenedSshStream {
                    environment_id: environment,
                    remote,
                    session_environment_id: environment,
                },
                streams.admit(environment, remote).unwrap(),
            );
            (input, frames)
        };
        let (_owner_input, mut owner) = stalled(false, DaemonFeatures::read(&daemon).await);
        let (_remote_input, mut remote) = stalled(true, DaemonFeatures::read(&daemon).await);
        let open = |remote: bool| {
            streams
                .open
                .lock()
                .unwrap()
                .get(&(environment, remote))
                .copied()
                .unwrap_or(0)
        };
        assert_eq!((open(false), open(true)), (1, 2));

        tokio::time::pause();
        timeout(REMOTE_HANDSHAKE * 2, async {
            while remote.next().await.is_some() {}
            while open(true) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the stalled remote stream ends at the deadline");
        assert!(
            timeout(REMOTE_HANDSHAKE * 2, async {
                while owner.next().await.is_some() {}
            })
            .await
            .is_err(),
            "the owner's stalled stream stays open"
        );
        assert_eq!((open(false), open(true)), (1, 1));
        tokio::time::resume();
        assert!(
            authenticated.stream_ended.try_recv().is_err(),
            "the authenticated remote stream stays open"
        );
        let (stdout, exit) = exec(&authenticated.client, "printf still").await;
        assert_eq!((stdout.as_slice(), exit), (&b"still"[..], Some(0)));
    }

    /// A remote flood, as many tailnet connections as the remote budget
    /// allows, leaves the owner's own SSH working, and the owner's full
    /// budget leaves remote connections theirs (#3609, slice 3).
    #[test]
    fn remote_streams_have_their_own_budget_apart_from_the_owners() {
        let streams = Arc::new(SshStreams::default());
        let environment = Uuid::new_v4();
        let mut remote = (0..MAX_REMOTE_STREAMS_PER_ENVIRONMENT)
            .map(|_| streams.admit(environment, true).unwrap())
            .collect::<Vec<_>>();
        let refused = streams.admit(environment, true).err().unwrap();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert!(refused.message().contains("remote"), "{refused:?}");
        let mut local = (0..MAX_STREAMS_PER_ENVIRONMENT)
            .map(|_| streams.admit(environment, false).unwrap())
            .collect::<Vec<_>>();
        while remote.len() < MAX_REMOTE_STREAMS {
            remote.push(streams.admit(Uuid::new_v4(), true).unwrap());
        }
        assert_eq!(
            streams.admit(Uuid::new_v4(), true).err().unwrap().code(),
            tonic::Code::ResourceExhausted
        );
        // The owner's total budget is untouched by every remote stream.
        while local.len() < MAX_STREAMS {
            local.push(streams.admit(Uuid::new_v4(), false).unwrap());
        }
        remote.clear();
        assert!(streams.admit(environment, true).is_ok());
        local.clear();
        assert!(streams.open.lock().unwrap().is_empty());
    }

    #[test]
    fn only_operations_that_stop_or_replace_the_vm_end_its_streams() {
        let environment = Uuid::new_v4();
        let operation = |kind, environment_id: Option<Uuid>| {
            let mut operation = test_operation(kind, environment_id.unwrap_or_default());
            operation.environment_id = environment_id;
            operation
        };
        for kind in [
            OperationKind::Stop,
            OperationKind::Restart,
            OperationKind::UpdateWorkspace,
            OperationKind::RollbackWorkspace,
            OperationKind::UpdateEnvironmentSources,
            OperationKind::GrowDisk,
            OperationKind::Delete,
        ] {
            assert!(replaces_vm(
                &operation(kind, Some(environment)),
                environment
            ));
            assert!(!replaces_vm(
                &operation(kind, Some(Uuid::new_v4())),
                environment
            ));
        }
        for kind in [
            OperationKind::Reconcile,
            OperationKind::UpdateHostPorts,
            OperationKind::UpdateCwRuntime,
            OperationKind::Start,
        ] {
            assert!(!replaces_vm(
                &operation(kind, Some(environment)),
                environment
            ));
        }
    }

    #[test]
    fn opening_an_ssh_stream_accepts_a_separate_session_environment_only_when_remote() {
        let local = Uuid::new_v4();
        let platform = Uuid::new_v4();
        assert_eq!(
            parse_open(v1::SshStreamOpen {
                environment_id: local.to_string(),
                remote: false,
                session_environment_id: String::new(),
            })
            .unwrap(),
            OpenedSshStream {
                environment_id: local,
                remote: false,
                session_environment_id: local,
            }
        );
        assert_eq!(
            parse_open(v1::SshStreamOpen {
                environment_id: local.to_string(),
                remote: true,
                session_environment_id: platform.to_string(),
            })
            .unwrap(),
            OpenedSshStream {
                environment_id: local,
                remote: true,
                session_environment_id: platform,
            }
        );
        assert_eq!(
            parse_open(v1::SshStreamOpen {
                environment_id: local.to_string(),
                remote: false,
                session_environment_id: platform.to_string(),
            })
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            parse_open(v1::SshStreamOpen {
                environment_id: local.to_string(),
                remote: true,
                session_environment_id: "not-a-uuid".to_owned(),
            })
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
    }

    /// A host peer's remote SSH stream carries the platform's environment UUID
    /// separately from the supervisor's local UUID, so `session@codewire.sh`
    /// (`cw shell` / `cw attach`) matches the platform ID and refuses the
    /// supervisor's local ID (#3609, slice 3).
    #[tokio::test]
    async fn a_remote_stream_checks_the_platform_environment_id_for_durable_sessions() {
        use codewire_client::session_wire::encode_frame;
        use codewire_client::{AttachSessionOpen, AttachSessionRequest, attach_session_request};

        let temp = tempfile::tempdir().unwrap();
        let daemon = in_process_daemon(temp.path()).await;
        let keys = HostKeys::new(temp.path());
        let local = Uuid::new_v4();
        let platform = Uuid::new_v4();
        let streams = Arc::new(SshStreams::default());
        let (operations, _) = broadcast::channel(16);
        let connected = connect_opened(
            daemon,
            keys.private(local).unwrap(),
            operations.subscribe(),
            OpenedSshStream {
                environment_id: local,
                remote: true,
                session_environment_id: platform,
            },
            streams.admit(local, true).unwrap(),
        )
        .await;

        let try_attach = |env_id: Uuid| {
            let client = &connected.client;
            async move {
                let mut channel = client.channel_open_session().await.unwrap();
                channel
                    .request_subsystem(true, "session@codewire.sh")
                    .await
                    .unwrap();
                let open = AttachSessionRequest {
                    input: Some(attach_session_request::Input::Open(Box::new(
                        AttachSessionOpen {
                            org_id: "org-test".to_owned(),
                            environment_id: env_id.to_string(),
                            session_id: "session-00000000-0000-4000-8000-000000000000".to_owned(),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                };
                channel
                    .data(&encode_frame(&open).unwrap()[..])
                    .await
                    .unwrap();
                let mut stderr = Vec::new();
                let mut status = None;
                timeout(Duration::from_secs(20), async {
                    while let Some(msg) = channel.wait().await {
                        match msg {
                            ChannelMsg::ExtendedData { data, ext: 1 } => {
                                stderr.extend_from_slice(&data)
                            }
                            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                            ChannelMsg::Close => break,
                            _ => {}
                        }
                    }
                })
                .await
                .expect("session attach ends");
                (status, String::from_utf8_lossy(&stderr).into_owned())
            }
        };

        let (local_status, local_stderr) = try_attach(local).await;
        assert_eq!(local_status, Some(1));
        assert!(
            local_stderr.contains(&format!("serves environment {platform}, not {local}")),
            "{local_stderr}"
        );

        let (platform_status, platform_stderr) = try_attach(platform).await;
        assert_eq!(platform_status, Some(1));
        assert!(
            platform_stderr.contains("not found"),
            "expected platform ID to pass the identity check and reach daemon lookup, got: {platform_stderr}"
        );
    }
}
