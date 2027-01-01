//! Durable session attachment over an environment's tailnet (#3827): the
//! client half of the daemon's `session@codewire.sh` SSH subsystem.
//!
//! An [`EnvironmentTailnet`] joins the environment's tailnet once and holds
//! one SSH connection to its daemon, verified against the host key the
//! platform recorded, for every attachment and reattachment that follows.
//! WireGuard starts on DERP and moves to direct UDP under the open
//! connection once disco proves a path; [`EnvironmentTailnet::path`] says
//! which path is in use and, when it is not direct UDP, why.
//!
//! An attachment is the same [`EnvironmentSessionAttachment`] the API path
//! returns, carrying the same messages, so a caller keeps one attach loop
//! and reconnects from its output offset on either transport.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use codewire_tailnet::conn::{Conn, PeerTransport};
use codewire_tailnet::node::Node;
use connectrpc::{ConnectError, ErrorCode};
use russh::keys::PublicKey;
use russh::{ChannelMsg, client};

use crate::session_wire::{FrameDecoder, SESSION_SUBSYSTEM, encode_frame};
use crate::tailnet::dial_tailnet_ssh;
use crate::{
    AttachSessionOpen, AttachSessionRequest, AttachSessionResponse, ClientError, CodewireClient,
    EnvironmentSessionAttachment, GetEnvironmentHostKeyRequest, attach_session_request,
};

/// The user the daemon's SSH server expects; the tailnet authenticated the
/// client before the connection arrived.
const SSH_USER: &str = "codewire";
/// Matches the daemon's server keepalive.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_MAX: usize = 3;
/// A connection that hears nothing for this long is dead, and the caller
/// reconnects. Keepalives alone cannot say so: a network cut can fill the
/// tailnet's bounded TCP buffers and stall russh's writer and keepalive timer
/// until the stack's 120 s idle timeout (#3861). A live connection hears the
/// daemon's keepalive or a reply to its own at least every
/// [`KEEPALIVE_INTERVAL`].
const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(45);

/// How long the end of a connection waits for its stream to shut down.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// How long opening a session attachment over an existing tailnet SSH
/// connection may take, from channel open through the daemon's first answer.
/// A healthy daemon answers in milliseconds; a half-dead connection over a
/// blackholed tunnel must fail fast so the caller can rebuild or fall back.
const TAILNET_ATTACH_TIMEOUT: Duration = Duration::from_secs(10);

/// Polling cadence while waiting for direct UDP upgrade. Short enough to
/// notice a ~10 ms disco pong promptly without busy-spinning.
const DIRECT_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(15);

/// The stream under an SSH connection, with its shutdown bounded by
/// [`SHUTDOWN_GRACE`]. russh shuts its stream down whenever the connection
/// ends, including after giving it up as dead, and keeps the connection's
/// channels open until that completes. The tailnet's TCP completes a
/// shutdown only once the peer acknowledges the pending data, so after a
/// network cut every attachment waited for the network to return or for the
/// stack's 120 s idle timeout (#3861). Past the grace the stream is dropped,
/// which resets the connection.
struct BoundedShutdown<S> {
    inner: S,
    deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BoundedShutdown<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BoundedShutdown<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let std::task::Poll::Ready(result) =
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        {
            return std::task::Poll::Ready(result);
        }
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(SHUTDOWN_GRACE)));
        deadline.as_mut().poll(cx).map(Ok)
    }
}

/// Which tailnet path carries the connection now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailnetPath {
    DirectUdp,
    PeerRelay,
    Derp,
}

impl TailnetPath {
    pub fn label(self) -> &'static str {
        match self {
            Self::DirectUdp => "direct UDP",
            Self::PeerRelay => "relay",
            Self::Derp => "DERP",
        }
    }
}

/// The path in use and, unless it is direct UDP, why not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailnetPathReport {
    pub path: TailnetPath,
    pub reason: Option<String>,
}

/// An SSH connection to an environment's daemon over any stream, verified
/// against the host key the platform recorded. [`EnvironmentTailnet`] runs
/// it over the tailnet; a native client may bring its own stream.
pub struct EnvironmentSsh {
    ssh: client::Handle<RecordedHostKey>,
}

impl EnvironmentSsh {
    /// Open the SSH connection over `stream`, refusing any host key other
    /// than `recorded_host_key`, one OpenSSH public key line.
    pub async fn connect<S>(stream: S, recorded_host_key: &str) -> anyhow::Result<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let expected = PublicKey::from_openssh(recorded_host_key)
            .context("the recorded SSH host key is not an OpenSSH public key")?;
        let config = Arc::new(client::Config {
            keepalive_interval: Some(KEEPALIVE_INTERVAL),
            keepalive_max: KEEPALIVE_MAX,
            inactivity_timeout: Some(INACTIVITY_TIMEOUT),
            ..Default::default()
        });
        let stream = BoundedShutdown {
            inner: stream,
            deadline: None,
        };
        let mut ssh = client::connect_stream(config, stream, RecordedHostKey { expected })
            .await
            .map_err(|error| anyhow!(error).context("SSH handshake with the environment"))?;
        let authenticated = ssh
            .authenticate_none(SSH_USER)
            .await
            .map(|result| matches!(result, client::AuthResult::Success));
        if !matches!(authenticated, Ok(true)) {
            return Err(anyhow!(
                "the environment's SSH server refused the connection"
            ));
        }
        Ok(Self { ssh })
    }

    /// Whether the connection has ended; a caller then connects again.
    pub fn is_closed(&self) -> bool {
        self.ssh.is_closed()
    }

    /// End the connection and wait, up to `limit`, until the daemon has it:
    /// the connection's stream closes only once the daemon acknowledged what
    /// was sent. The daemon then ends every command on it at once. Without
    /// this, a client that exits takes its user-space network with it, and
    /// the daemon learns of the end only from its keepalive.
    pub async fn close(&self, limit: Duration) {
        let started = std::time::Instant::now();
        let _ = self
            .ssh
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        let _ = tokio::time::timeout(limit, async {
            while !self.ssh.is_closed() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        crate::tailnet::debug_phase("ssh_close", started);
    }

    /// Attach to a durable session at `open.output_offset`. The attachment
    /// ends with a retryable error if the connection drops, and with the
    /// daemon's reason if it refuses.
    pub async fn attach(
        &self,
        open: AttachSessionOpen,
    ) -> Result<EnvironmentSessionAttachment, ClientError> {
        attach_over(&self.ssh, open).await
    }

    /// Open an interactive login shell on a terminal of `columns` x `rows`,
    /// as `ssh` does: the shell belongs to this connection and ends with it
    /// (plain `cw shell`, owner 2026-11-01 on #3827).
    pub async fn open_shell(
        &self,
        term: &str,
        columns: u32,
        rows: u32,
    ) -> anyhow::Result<InteractiveShell> {
        let channel = self
            .ssh
            .channel_open_session()
            .await
            .context("open an SSH session channel")?;
        let (mut read, write) = channel.split();
        write
            .request_pty(true, term, columns, rows, 0, 0, &[])
            .await
            .context("request a terminal")?;
        write.request_shell(true).await.context("request a shell")?;
        // One reply for the terminal and one for the shell, in order.
        for request in ["terminal", "shell"] {
            loop {
                match read.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::Failure) => {
                        return Err(anyhow!("the environment refused the {request} request"));
                    }
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                        return Err(anyhow!(
                            "the environment refused the {request} request: {}",
                            String::from_utf8_lossy(&data).trim()
                        ));
                    }
                    Some(_) => {}
                    None => return Err(anyhow!("the SSH connection closed")),
                }
            }
        }
        Ok(InteractiveShell {
            input: ShellInput { write },
            output: ShellOutput { read },
        })
    }

    /// Run one command line, as `ssh HOST COMMAND` does: no session is
    /// made, output and the exit status come back on the channel, and the
    /// command ends with it (`cw exec`). With `tty`, `(term, columns, rows)`,
    /// the command gets a terminal.
    pub async fn exec(
        &self,
        line: &str,
        tty: Option<(&str, u32, u32)>,
    ) -> anyhow::Result<InteractiveShell> {
        let started = std::time::Instant::now();
        let channel = self
            .ssh
            .channel_open_session()
            .await
            .context("open an SSH session channel")?;
        let (mut read, write) = channel.split();
        if let Some((term, columns, rows)) = tty {
            write
                .request_pty(true, term, columns, rows, 0, 0, &[])
                .await
                .context("request a terminal")?;
            wait_for_success(&mut read, "terminal").await?;
        }
        write
            .exec(true, line.as_bytes().to_vec())
            .await
            .context("request the command")?;
        wait_for_success(&mut read, "command").await?;
        crate::tailnet::debug_phase("ssh_exec", started);
        Ok(InteractiveShell {
            input: ShellInput { write },
            output: ShellOutput { read },
        })
    }
}

/// The server's answer to one channel request: success, or why not.
async fn wait_for_success(read: &mut russh::ChannelReadHalf, request: &str) -> anyhow::Result<()> {
    loop {
        match read.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => {
                return Err(anyhow!("the environment refused the {request} request"));
            }
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                return Err(anyhow!(
                    "the environment refused the {request} request: {}",
                    String::from_utf8_lossy(&data).trim()
                ));
            }
            Some(_) => {}
            None => return Err(anyhow!("the SSH connection closed")),
        }
    }
}

/// An interactive shell on the environment, in two halves so input and
/// output run independently.
pub struct InteractiveShell {
    pub input: ShellInput,
    pub output: ShellOutput,
}

pub struct ShellInput {
    write: russh::ChannelWriteHalf<client::Msg>,
}

impl ShellInput {
    pub async fn write(&self, data: &[u8]) -> anyhow::Result<()> {
        self.write
            .data_bytes(data.to_vec())
            .await
            .context("the SSH connection closed")
    }

    pub async fn resize(&self, columns: u32, rows: u32) -> anyhow::Result<()> {
        self.write
            .window_change(columns, rows, 0, 0)
            .await
            .context("the SSH connection closed")
    }

    /// No more input; the shell sees end of file.
    pub async fn close(&self) -> anyhow::Result<()> {
        self.write.eof().await.context("the SSH connection closed")
    }

    /// Close this SSH channel at once so the daemon terminates any command
    /// still running on it while keeping the parent SSH connection open.
    pub async fn close_channel(&self) -> anyhow::Result<()> {
        self.write
            .close()
            .await
            .context("the SSH connection closed")
    }
}

/// What the shell sends back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// The shell exited with this status; the channel closes next.
    Exit(u32),
}

pub struct ShellOutput {
    read: russh::ChannelReadHalf,
}

impl ShellOutput {
    /// The next output or exit status; `None` once the channel closed, which
    /// without an exit status means the connection dropped.
    pub async fn next(&mut self) -> Option<ShellEvent> {
        loop {
            match self.read.wait().await? {
                ChannelMsg::Data { data } => return Some(ShellEvent::Stdout(data.to_vec())),
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    return Some(ShellEvent::Stderr(data.to_vec()));
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    return Some(ShellEvent::Exit(exit_status));
                }
                ChannelMsg::Close => return None,
                _ => {}
            }
        }
    }
}

/// One environment's tailnet and the SSH connection to its daemon.
pub struct EnvironmentTailnet {
    ssh: Arc<EnvironmentSsh>,
    conn: Arc<Conn>,
    peer: Node,
    derp_forced: bool,
    coordinator: tokio::task::AbortHandle,
    /// Ends the SSH connection once the coordinator refuses this client, so
    /// its shell and commands end at once rather than on SSH's timeout.
    refused: tokio::task::JoinHandle<()>,
    refusal: Arc<std::sync::OnceLock<crate::ClientError>>,
}

impl Drop for EnvironmentTailnet {
    fn drop(&mut self) {
        self.coordinator.abort();
        self.refused.abort();
        self.conn.close();
    }
}

/// How long the refused client waits for the daemon to acknowledge its SSH
/// disconnect; the daemon has already dropped it as a peer, so this rarely
/// completes and only bounds the wait.
const REFUSED_CLOSE_LIMIT: Duration = Duration::from_secs(1);

impl EnvironmentTailnet {
    /// Join `environment_id`'s tailnet for a terminal session (`cw shell`,
    /// `cw run`, `cw attach`) and open an SSH connection to its daemon,
    /// refusing a host key other than the one the platform recorded.
    pub async fn connect(
        client: &CodewireClient,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<Self> {
        Self::connect_with_surface(
            client,
            org_id,
            environment_id,
            codewire_proto::codewire::internal::v1::CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_TERMINAL,
        )
        .await
    }

    /// Join `environment_id`'s tailnet for a one-shot `cw exec` command,
    /// recorded under the `exec` surface in the Sandbox's audit log (#6189).
    pub async fn connect_exec(
        client: &CodewireClient,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<Self> {
        Self::connect_with_surface(
            client,
            org_id,
            environment_id,
            codewire_proto::codewire::internal::v1::CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_EXEC,
        )
        .await
    }

    /// Record one multiplexed `cw exec` access in the Sandbox audit log
    /// (#6189, #6790) and re-verify coordinator authorization off the critical
    /// path. Returns `Err(Some(refusal))` when the coordinator refuses access.
    pub async fn record_warm_exec_access(
        client: &CodewireClient,
        org_id: &str,
        environment_id: &str,
        timeout: Duration,
    ) -> Result<(), Option<ClientError>> {
        crate::tailnet::record_warm_exec_access(client, org_id, environment_id, timeout).await
    }

    async fn connect_with_surface(
        client: &CodewireClient,
        org_id: &str,
        environment_id: &str,
        surface: codewire_proto::codewire::internal::v1::CoordinateClientSurface,
    ) -> anyhow::Result<Self> {
        let fetch_host_key = || async {
            client
                .get_environment_host_key(GetEnvironmentHostKeyRequest {
                    org_id: org_id.into(),
                    environment_id: environment_id.into(),
                    ..Default::default()
                })
                .await
                .map(|response| response.public_key_openssh)
                .context("read the environment's recorded SSH host key")
        };
        let dial = async {
            let dialed = dial_tailnet_ssh(client, org_id, environment_id, surface).await?;
            Ok(DialedSession {
                stream: dialed.stream,
                coordinator_task: dialed.coordinator_task,
                conn: dialed.conn,
                peer: dialed.peer,
                environment_uuid: dialed.environment_uuid,
                dial_timeout: dialed.dial_timeout,
            })
        };
        connect_with_dialer(
            fetch_host_key,
            dial,
            |conn, environment_uuid, dial_timeout| async move {
                crate::tailnet::dial_tailnet_ssh_tcp(&conn, environment_uuid, dial_timeout).await
            },
        )
        .await
    }

    /// Whether the connection has ended, or the coordinator refused this
    /// client (its access was revoked); a caller then connects again, and is
    /// told why if it may not.
    pub fn is_closed(&self) -> bool {
        self.ssh.is_closed() || self.refused.is_finished()
    }

    /// Why the coordinator refused this client, once it has: the server's
    /// own error, such as "access revoked" (#3586).
    pub fn refusal(&self) -> Option<crate::ClientError> {
        self.refusal.get().cloned()
    }

    /// Open an interactive shell over this environment's tailnet; see
    /// [`EnvironmentSsh::open_shell`].
    pub async fn open_shell(
        &self,
        term: &str,
        columns: u32,
        rows: u32,
    ) -> anyhow::Result<InteractiveShell> {
        self.ssh.open_shell(term, columns, rows).await
    }

    /// End the SSH connection to the daemon; see [`EnvironmentSsh::close`].
    pub async fn close(&self, limit: Duration) {
        self.ssh.close(limit).await;
    }

    /// Run one command line over this environment's tailnet; see
    /// [`EnvironmentSsh::exec`].
    pub async fn exec(
        &self,
        line: &str,
        tty: Option<(&str, u32, u32)>,
    ) -> anyhow::Result<InteractiveShell> {
        self.ssh.exec(line, tty).await
    }

    /// Attach to a durable session over this environment's tailnet.
    pub async fn attach(
        &self,
        open: AttachSessionOpen,
    ) -> Result<EnvironmentSessionAttachment, ClientError> {
        self.ssh.attach(open).await
    }

    /// Wait up to `limit` for direct UDP, so a first report of the path is
    /// not the DERP every connection starts on. Returns at once when direct
    /// UDP is forced off or when the environment published no direct UDP
    /// endpoint.
    pub async fn wait_for_direct(&self, limit: Duration) -> anyhow::Result<TailnetPathReport> {
        let can_attempt_direct = !self.derp_forced && !self.peer.endpoints.is_empty();
        wait_for_direct_with(limit, DIRECT_WAIT_POLL_INTERVAL, can_attempt_direct, || {
            self.path()
        })
        .await
    }

    /// The path carrying the connection now.
    pub fn path(&self) -> anyhow::Result<TailnetPathReport> {
        let probe = self.conn.probe_peer_path(&self.peer)?;
        let path = match probe.transport {
            PeerTransport::DirectUdp => TailnetPath::DirectUdp,
            PeerTransport::PeerRelay => TailnetPath::PeerRelay,
            PeerTransport::DerpRelay | PeerTransport::Unknown => TailnetPath::Derp,
        };
        let reason = (path != TailnetPath::DirectUdp)
            .then(|| not_direct_reason(self.derp_forced, &self.peer));
        Ok(TailnetPathReport { path, reason })
    }
}

async fn attach_over(
    ssh: &client::Handle<RecordedHostKey>,
    open: AttachSessionOpen,
) -> Result<EnvironmentSessionAttachment, ClientError> {
    attach_over_with_timeout(ssh, open, TAILNET_ATTACH_TIMEOUT).await
}

async fn attach_over_with_timeout(
    ssh: &client::Handle<RecordedHostKey>,
    open: AttachSessionOpen,
    limit: Duration,
) -> Result<EnvironmentSessionAttachment, ClientError> {
    let deadline = tokio::time::Instant::now() + limit;
    let lost = || {
        ClientError::from(ConnectError::unavailable(
            "the tailnet SSH connection was lost",
        ))
    };
    let timed_out = || {
        ClientError::new(
            ErrorCode::DeadlineExceeded,
            "the tailnet SSH attachment timed out",
        )
    };
    let mut channel = tokio::time::timeout_at(deadline, ssh.channel_open_session())
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| lost())?;
    tokio::time::timeout_at(deadline, channel.request_subsystem(true, SESSION_SUBSYSTEM))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| lost())?;
    tokio::time::timeout_at(deadline, async {
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) => {
                    return Err(ClientError::new(
                        ErrorCode::Unimplemented,
                        "the environment's daemon does not serve session attachment over SSH",
                    ));
                }
                Some(_) => {}
                None => return Err(lost()),
            }
        }
    })
    .await
    .map_err(|_| timed_out())??;
    let open = AttachSessionRequest {
        input: Some(attach_session_request::Input::Open(Box::new(open))),
        ..Default::default()
    };
    let frame = encode_frame(&open)
        .map_err(|error| ClientError::new(ErrorCode::InvalidArgument, error.to_string()))?;
    tokio::time::timeout_at(deadline, channel.data(&frame[..]))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| lost())?;

    let (input_tx, input_rx) = tokio::sync::mpsc::channel(32);
    let (output_tx, output_rx) = tokio::sync::mpsc::channel(32);
    let (terminal_error_tx, terminal_error_rx) = tokio::sync::watch::channel(None);
    let driver = tokio::spawn(drive_attachment(
        channel,
        input_rx,
        output_tx,
        terminal_error_tx,
    ));
    let mut attachment =
        EnvironmentSessionAttachment::from_parts(input_tx, terminal_error_rx, output_rx, driver);
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    attachment.wait_for_answer(remaining).await?;
    Ok(attachment)
}

/// Polls `probe` at `poll_interval` up to `limit` until `DirectUdp` is active,
/// returning immediately when `can_attempt_direct` is false (forced DERP or the
/// peer published no direct UDP endpoint).
async fn wait_for_direct_with<F>(
    limit: Duration,
    poll_interval: Duration,
    can_attempt_direct: bool,
    mut probe: F,
) -> anyhow::Result<TailnetPathReport>
where
    F: FnMut() -> anyhow::Result<TailnetPathReport>,
{
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let report = probe()?;
        if report.path == TailnetPath::DirectUdp
            || !can_attempt_direct
            || tokio::time::Instant::now() >= deadline
        {
            return Ok(report);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(poll_interval.min(remaining)).await;
    }
}

/// Why the connection is not on direct UDP, from what the environment
/// published: forced DERP, no direct endpoint, or endpoints that did not
/// answer from this network.
fn not_direct_reason(derp_forced: bool, peer: &Node) -> String {
    if derp_forced {
        "DERP was forced (CW_DERP_ONLY)".into()
    } else if peer.endpoints.is_empty() {
        "the environment published no direct UDP endpoint".into()
    } else {
        "the environment's direct UDP endpoint did not answer from this network (UDP may be blocked)"
            .into()
    }
}

async fn drive_attachment(
    mut channel: russh::Channel<client::Msg>,
    mut input: tokio::sync::mpsc::Receiver<AttachSessionRequest>,
    output: tokio::sync::mpsc::Sender<Result<AttachSessionResponse, ClientError>>,
    terminal_error: tokio::sync::watch::Sender<Option<ClientError>>,
) {
    let mut frames = FrameDecoder::default();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    let mut input_open = true;
    let ended = 'attached: loop {
        loop {
            match frames.next_message::<AttachSessionResponse>() {
                Ok(Some(response)) => {
                    if output.send(Ok(response)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    break 'attached Some(ClientError::new(ErrorCode::Internal, error.to_string()));
                }
            }
        }
        tokio::select! {
            request = input.recv(), if input_open => match request {
                Some(request) => {
                    let frame = match encode_frame(&request) {
                        Ok(frame) => frame,
                        Err(error) => break Some(ClientError::new(ErrorCode::InvalidArgument, error.to_string())),
                    };
                    if channel.data(&frame[..]).await.is_err() {
                        break Some(ClientError::from(ConnectError::unavailable("the tailnet SSH connection was lost")));
                    }
                }
                None => {
                    input_open = false;
                    let _ = channel.eof().await;
                }
            },
            message = channel.wait() => match message {
                Some(ChannelMsg::Data { data }) => frames.push(&data),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.extend_from_slice(&data),
                Some(ChannelMsg::ExitStatus { exit_status: status }) => exit_status = Some(status),
                Some(ChannelMsg::Close) | None => break match exit_status {
                    // The attachment ended normally: detached, or the
                    // session finished and its last status was sent.
                    Some(0) => None,
                    Some(status) => Some(relay_failure(status, &stderr)),
                    // No exit status: the connection dropped under it.
                    None => Some(ClientError::from(ConnectError::unavailable(
                        "the tailnet SSH connection was lost",
                    ))),
                },
                Some(_) => {}
            },
        }
    };
    if let Some(error) = ended {
        let _ = terminal_error.send(Some(error.clone()));
        let _ = output.send(Err(error)).await;
    }
}

/// How the environment's relay ended a session attachment with an error. Its
/// daemon having stopped answering, as while the sandbox restarts, is worth
/// trying again (#4342); any other status is a refusal. A relay from before
/// that distinction ends every failure with 1, which stays a refusal.
fn relay_failure(status: u32, stderr: &[u8]) -> ClientError {
    let message = String::from_utf8_lossy(stderr).trim().to_owned();
    if status == crate::session_wire::TEMPORARY_FAILURE_EXIT {
        ClientError::from(ConnectError::unavailable(message))
    } else {
        ClientError::new(ErrorCode::FailedPrecondition, message)
    }
}

/// Connects SSH over `initial_stream`, pinned to `initial_host_key`.
///
/// Because [`EnvironmentTailnet::connect_with_surface`] fetches the recorded
/// host key in parallel with dialing the tailnet, a Pod replacement that
/// completes during the dial can leave `initial_host_key` stale while
/// `initial_stream` reaches the replacement Pod. On [`russh::Error::UnknownKey`],
/// re-reads the authoritative recorded host key once and retries over a fresh
/// stream only when the platform now records a different key; if the recorded
/// key is unchanged (or the refresh fails), fails closed with the original
/// error.
async fn connect_ssh_refreshing_rotated_host_key<S, FetchKey, FetchKeyFut, Redial, RedialFut>(
    initial_stream: S,
    initial_host_key: &str,
    fetch_host_key: FetchKey,
    redial: Redial,
) -> anyhow::Result<EnvironmentSsh>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    FetchKey: FnOnce() -> FetchKeyFut,
    FetchKeyFut: std::future::Future<Output = anyhow::Result<String>>,
    Redial: FnOnce() -> RedialFut,
    RedialFut: std::future::Future<Output = anyhow::Result<S>>,
{
    match EnvironmentSsh::connect(initial_stream, initial_host_key).await {
        Ok(ssh) => Ok(ssh),
        Err(error) if is_unknown_server_key(&error) => {
            let refreshed_host_key = match fetch_host_key().await {
                Ok(key) if key != initial_host_key => key,
                Ok(_) | Err(_) => return Err(error),
            };
            let fresh_stream = redial().await?;
            EnvironmentSsh::connect(fresh_stream, &refreshed_host_key).await
        }
        Err(error) => Err(error),
    }
}

fn is_unknown_server_key(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<russh::Error>(),
            Some(russh::Error::UnknownKey)
        )
    })
}

pub(crate) struct DialedSession<S> {
    pub(crate) stream: S,
    pub(crate) coordinator_task: crate::tailnet::CoordinatorTaskGuard,
    pub(crate) conn: Arc<Conn>,
    pub(crate) peer: Node,
    pub(crate) environment_uuid: uuid::Uuid,
    pub(crate) dial_timeout: Duration,
}

pub(crate) async fn connect_with_dialer<S, FKey, KeyFut, FDial, FRedial, RedialFut>(
    fetch_host_key: FKey,
    dial: FDial,
    mut redial: FRedial,
) -> anyhow::Result<EnvironmentTailnet>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    FKey: Fn() -> KeyFut,
    KeyFut: std::future::Future<Output = anyhow::Result<String>>,
    FDial: std::future::Future<Output = anyhow::Result<DialedSession<S>>>,
    FRedial: FnMut(Arc<Conn>, uuid::Uuid, Duration) -> RedialFut,
    RedialFut: std::future::Future<Output = anyhow::Result<S>>,
{
    let (recorded_host_key, dialed) = tokio::try_join!(fetch_host_key(), dial)?;
    let coordinator = dialed.coordinator_task;
    let conn = dialed.conn;
    let environment_uuid = dialed.environment_uuid;
    let dial_timeout = dialed.dial_timeout;
    let ssh_started = std::time::Instant::now();
    // `codewire-netstack`'s TCP connect resolves before SYN-ACK completes,
    // so bound the initial SSH handshake by `dial_timeout` instead of
    // waiting for the 45 s inactivity timeout on a blackholed tunnel.
    // `coordinator` stays wrapped in `CoordinatorTaskGuard` across this
    // `.await` so future cancellation, handshake failure, or timeout aborts
    // the coordinator task and closes `conn` immediately.
    let ssh = match tokio::time::timeout(
        dial_timeout,
        connect_ssh_refreshing_rotated_host_key(
            dialed.stream,
            &recorded_host_key,
            fetch_host_key,
            || redial(Arc::clone(&conn), environment_uuid, dial_timeout),
        ),
    )
    .await
    {
        Ok(Ok(ssh)) => Arc::new(ssh),
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Err(anyhow!(
                "SSH handshake with the environment timed out after {}",
                crate::tailnet::humantime(dial_timeout)
            ));
        }
    };
    crate::tailnet::debug_phase("ssh_connect", ssh_started);
    let coordinator = coordinator.into_handle();
    let refusal = Arc::new(std::sync::OnceLock::new());
    let coordinator_abort = coordinator.abort_handle();
    let refused = tokio::spawn({
        let ssh = Arc::clone(&ssh);
        let refusal = Arc::clone(&refusal);
        async move {
            if let Ok(error) = coordinator.await
                && let Some(refused) = error.into_refusal()
            {
                // This task is the cell's only writer, so it is empty here.
                let _ = refusal.set(refused);
            }
            ssh.close(REFUSED_CLOSE_LIMIT).await;
        }
    });
    Ok(EnvironmentTailnet {
        ssh,
        conn,
        peer: dialed.peer,
        derp_forced: std::env::var_os("CW_DERP_ONLY").is_some(),
        coordinator: coordinator_abort,
        refused,
        refusal,
    })
}

/// Accepts only the host key the platform recorded for the environment.
struct RecordedHostKey {
    expected: PublicKey,
}

impl client::Handler for RecordedHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.key_data() == self.expected.key_data()
            }
            russh::keys::PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

#[cfg(test)]
#[path = "tailnet_session/attach_tests.rs"]
mod attach_tests;

#[cfg(test)]
#[path = "tailnet_ssh_flush_tests.rs"]
mod flush_tests;

#[cfg(test)]
pub(crate) fn test_conn_and_coordinator() -> (
    Arc<Conn>,
    std::sync::Weak<Conn>,
    crate::tailnet::CoordinatorTaskGuard,
    tokio::sync::oneshot::Receiver<()>,
    Node,
) {
    use codewire_tailnet::conn::{Options as ConnOptions, Transport};
    use codewire_tailnet::node::{DiscoPublic, NodePublic, prefix_from_uuid};
    use tokio::sync::mpsc;

    let client_id = uuid::Uuid::new_v4();
    let peer_id = uuid::Uuid::new_v4();
    let mut opts = ConnOptions::new(client_id);
    opts.addresses = vec![prefix_from_uuid(&client_id)];
    let (to_tx, _to_rx) = mpsc::unbounded_channel();
    let (_from_tx, from_rx) = mpsc::unbounded_channel();
    let transport = Transport {
        to_transport: to_tx,
        from_transport: from_rx,
        peer_updates: None,
        path_probe: None,
        local_endpoint_updates: None,
    };
    let conn = Arc::new(Conn::new(opts, transport).expect("create test Conn"));
    let weak_conn = Arc::downgrade(&conn);

    struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }
    let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
    let task_conn = Arc::clone(&conn);
    let coordinator_handle = tokio::spawn(async move {
        let _drop_signal = DropSignal(Some(dropped_tx));
        let _held_conn = task_conn;
        std::future::pending::<crate::coordinator::Error>().await
    });
    let coordinator_guard = crate::tailnet::CoordinatorTaskGuard::new(coordinator_handle, &conn);
    let peer = Node {
        id: peer_id,
        as_of: time::OffsetDateTime::now_utc(),
        key: NodePublic::from_raw([1; 32]),
        disco_key: DiscoPublic::from_raw([2; 32]),
        preferred_derp: 1,
        derp_latency: None,
        addresses: vec![prefix_from_uuid(&peer_id)],
        endpoints: Vec::new(),
    };
    (conn, weak_conn, coordinator_guard, dropped_rx, peer)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context as TaskContext, Poll};

    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    use super::*;

    /// A server that admits the `none` user, as the daemon's does once the
    /// tailnet has authenticated the client, and keeps the channels it opens.
    #[derive(Default)]
    struct Admit {
        channels: Vec<russh::Channel<server::Msg>>,
    }

    impl server::Handler for Admit {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<server::Auth, Self::Error> {
            Ok(server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.channels.push(channel);
            reply.accept().await;
            Ok(())
        }
    }

    /// The client's end of the connection, which can go silent the way the
    /// tailnet's TCP does in a network cut: writes are taken but go nowhere,
    /// a flush waits for an acknowledgement that never comes, and nothing is
    /// read.
    struct Cuttable {
        inner: DuplexStream,
        cut: Arc<AtomicBool>,
    }

    impl AsyncRead for Cuttable {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.cut.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Cuttable {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.cut.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(buf.len()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.cut.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            // The tailnet's TCP shuts down only once its data is acknowledged.
            if self.cut.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    // A network cut that sends no reset (#3861): the connection is given up
    // within the inactivity timeout, not the tailnet TCP's 120 s idle
    // timeout, so `cw shell` reconnects while typed keys can still reach the
    // shell.
    #[tokio::test]
    async fn a_silent_cut_is_noticed_within_the_inactivity_timeout() {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let host_key = key.public_key().to_openssh().unwrap();
        let config = Arc::new(server::Config {
            keys: vec![key],
            ..Default::default()
        });
        let (client_end, server_end) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let running = server::run_stream(config, server_end, Admit::default()).await?;
            running.await
        });
        let cut = Arc::new(AtomicBool::new(false));
        let ssh = EnvironmentSsh::connect(
            Cuttable {
                inner: client_end,
                cut: cut.clone(),
            },
            &host_key,
        )
        .await
        .expect("the connection opens");
        // What an attachment rides on: it ends only when the channel does.
        let mut channel = ssh
            .ssh
            .channel_open_session()
            .await
            .expect("a channel opens");

        cut.store(true, Ordering::SeqCst);
        // Typed during the cut: its flush never completes.
        channel
            .data(&b"typed"[..])
            .await
            .expect("the write is queued");
        // Only the deadlines are under test, and everything here is in
        // memory: the idle runtime advances straight to each timer.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let ended = tokio::time::timeout(Duration::from_secs(600), async {
            while channel.wait().await.is_some() {}
        })
        .await;
        assert!(
            ended.is_ok(),
            "the channel of a silent connection never ended"
        );
        assert!(
            started.elapsed() <= INACTIVITY_TIMEOUT + SHUTDOWN_GRACE + Duration::from_secs(1),
            "the channel ended after {:?}",
            started.elapsed()
        );
        assert!(ssh.is_closed());
        server.abort();
    }

    fn spawn_ssh_server(
        key: PrivateKey,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::Sender<DuplexStream>,
    ) {
        let config = Arc::new(server::Config {
            keys: vec![key],
            ..Default::default()
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel::<DuplexStream>(4);
        let task = tokio::spawn(async move {
            while let Some(stream) = rx.recv().await {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(config, stream, Admit::default()).await
                    {
                        let _ = running.await;
                    }
                });
            }
        });
        (task, tx)
    }

    #[tokio::test]
    async fn unknown_server_key_refreshes_and_retries_once_when_recorded_key_rotated() {
        let stale_key = PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32]));
        let rotated_key = PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]));
        let stale_pub = stale_key.public_key().to_openssh().unwrap();
        let rotated_pub = rotated_key.public_key().to_openssh().unwrap();

        let (server, server_tx) = spawn_ssh_server(rotated_key);
        let (initial_client, initial_server) = tokio::io::duplex(64 * 1024);
        server_tx.send(initial_server).await.unwrap();

        let redial_tx = server_tx.clone();
        let redials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let redials_ref = Arc::clone(&redials);
        let ssh = connect_ssh_refreshing_rotated_host_key(
            initial_client,
            &stale_pub,
            || async { Ok(rotated_pub.clone()) },
            || async move {
                redials_ref.fetch_add(1, Ordering::SeqCst);
                let (fresh_client, fresh_server) = tokio::io::duplex(64 * 1024);
                redial_tx.send(fresh_server).await.unwrap();
                Ok(fresh_client)
            },
        )
        .await
        .expect("SSH handshake must succeed after refreshing a rotated recorded host key");

        assert_eq!(redials.load(Ordering::SeqCst), 1);
        assert!(!ssh.is_closed());
        ssh.close(Duration::from_secs(1)).await;
        server.abort();
    }

    #[tokio::test]
    async fn unknown_server_key_fails_closed_without_redial_when_recorded_key_is_unchanged() {
        let recorded_key = PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]));
        let rogue_key = PrivateKey::from(Ed25519Keypair::from_seed(&[4; 32]));
        let recorded_pub = recorded_key.public_key().to_openssh().unwrap();

        let (server, server_tx) = spawn_ssh_server(rogue_key);
        let (initial_client, initial_server) = tokio::io::duplex(64 * 1024);
        server_tx.send(initial_server).await.unwrap();

        let redials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let redials_ref = Arc::clone(&redials);
        let error = connect_ssh_refreshing_rotated_host_key(
            initial_client,
            &recorded_pub,
            || async { Ok(recorded_pub.clone()) },
            || async move {
                redials_ref.fetch_add(1, Ordering::SeqCst);
                let (fresh_client, _fresh_server) = tokio::io::duplex(64 * 1024);
                Ok(fresh_client)
            },
        )
        .await
        .err()
        .expect("unchanged recorded host key must fail closed on UnknownKey");

        assert!(is_unknown_server_key(&error), "unexpected error: {error:#}");
        assert_eq!(redials.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_direct_returns_immediately_when_peer_has_no_direct_endpoints() {
        let started = tokio::time::Instant::now();
        let mut polls = 0;
        let report = wait_for_direct_with(
            Duration::from_secs(2),
            DIRECT_WAIT_POLL_INTERVAL,
            false,
            || {
                polls += 1;
                Ok(TailnetPathReport {
                    path: TailnetPath::Derp,
                    reason: Some("the environment published no direct UDP endpoint".into()),
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(report.path, TailnetPath::Derp);
        assert_eq!(polls, 1);
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "must not burn 2 s when no direct UDP endpoint can ever answer"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_direct_notices_upgrade_on_tight_poll_cadence() {
        let started = tokio::time::Instant::now();
        let mut polls = 0;
        let report = wait_for_direct_with(
            Duration::from_secs(2),
            DIRECT_WAIT_POLL_INTERVAL,
            true,
            || {
                polls += 1;
                if polls >= 2 {
                    Ok(TailnetPathReport {
                        path: TailnetPath::DirectUdp,
                        reason: None,
                    })
                } else {
                    Ok(TailnetPathReport {
                        path: TailnetPath::Derp,
                        reason: Some("probing".into()),
                    })
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(report.path, TailnetPath::DirectUdp);
        assert_eq!(started.elapsed(), DIRECT_WAIT_POLL_INTERVAL);
    }

    #[tokio::test]
    async fn cancelled_connect_during_ssh_handshake_aborts_coordinator_and_drops_conn() {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[11; 32]));
        let host_key = key.public_key().to_openssh().unwrap();
        let (conn, weak_conn, coordinator_guard, coordinator_dropped, peer) =
            test_conn_and_coordinator();
        let (client_end, _stalled_server_end) = tokio::io::duplex(4096);
        let ssh_phase_entered = Arc::new(tokio::sync::Notify::new());
        let ssh_phase_entered_tx = Arc::clone(&ssh_phase_entered);

        let connect_fut = connect_with_dialer(
            || {
                let host_key = host_key.clone();
                async move { Ok(host_key) }
            },
            async move {
                ssh_phase_entered_tx.notify_one();
                Ok(DialedSession {
                    stream: client_end,
                    coordinator_task: coordinator_guard,
                    conn,
                    peer,
                    environment_uuid: uuid::Uuid::new_v4(),
                    dial_timeout: Duration::from_secs(30),
                })
            },
            |_conn, _uuid, _timeout| async { Err(anyhow!("unexpected redial")) },
        );

        let mut connect_fut = Box::pin(connect_fut);
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = &mut connect_fut => panic!("stalled SSH handshake should not complete"),
                _ = async {
                    ssh_phase_entered.notified().await;
                    // Yield so `connect_with_dialer` advances past `try_join!` into the SSH handshake.
                    tokio::task::yield_now().await;
                    tokio::task::yield_now().await;
                } => {}
            }
        })
        .await
        .expect("connect future must reach SSH handshake promptly");
        // Cancel the speculative connect future mid-SSH handshake.
        drop(connect_fut);

        tokio::time::timeout(Duration::from_secs(2), coordinator_dropped)
            .await
            .expect("coordinator task must stop promptly when connect future is cancelled")
            .expect("coordinator drop signal must fire");

        // Wait briefly for the aborted coordinator task to release its Arc<Conn>.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while weak_conn.upgrade().is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "Arc<Conn> must be dropped after cancelled connect"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn cancelled_or_failed_host_key_after_dial_aborts_coordinator_and_drops_conn() {
        for fail_host_key in [false, true] {
            let (conn, weak_conn, coordinator_guard, coordinator_dropped, peer) =
                test_conn_and_coordinator();
            let (client_end, _stalled_server_end) = tokio::io::duplex(4096);
            // Use a level-triggered watch channel rather than `Notify::notify_waiters()`
            // so waiters that poll after `dial` completes never miss the wakeup.
            let (dial_done_tx, mut dial_done_rx) = tokio::sync::watch::channel(false);
            let dial_done_tx = Arc::new(dial_done_tx);
            let dial_done_tx_for_dial = Arc::clone(&dial_done_tx);
            let dial_done_key_rx = dial_done_tx.subscribe();

            let connect_fut = connect_with_dialer(
                move || {
                    let mut dial_done_key_rx = dial_done_key_rx.clone();
                    async move {
                        dial_done_key_rx
                            .wait_for(|done| *done)
                            .await
                            .expect("dial signal must fire");
                        if fail_host_key {
                            Err(anyhow!("host key fetch failed"))
                        } else {
                            std::future::pending::<anyhow::Result<String>>().await
                        }
                    }
                },
                async move {
                    let _ = dial_done_tx_for_dial.send(true);
                    Ok(DialedSession {
                        stream: client_end,
                        coordinator_task: coordinator_guard,
                        conn,
                        peer,
                        environment_uuid: uuid::Uuid::new_v4(),
                        dial_timeout: Duration::from_secs(30),
                    })
                },
                |_conn, _uuid, _timeout| async { Err(anyhow!("unexpected redial")) },
            );

            if fail_host_key {
                let err = tokio::time::timeout(Duration::from_secs(2), connect_fut)
                    .await
                    .expect("host key failure must return promptly")
                    .err()
                    .expect("host key error must fail connect");
                assert!(err.to_string().contains("host key fetch failed"));
            } else {
                let mut connect_fut = Box::pin(connect_fut);
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::select! {
                        _ = &mut connect_fut => panic!("pending host key should not complete"),
                        _ = async {
                            dial_done_rx
                                .wait_for(|done| *done)
                                .await
                                .expect("dial signal must fire");
                            tokio::task::yield_now().await;
                            tokio::task::yield_now().await;
                        } => {}
                    }
                })
                .await
                .expect("dial must complete before cancellation");
                drop(connect_fut);
            }

            tokio::time::timeout(Duration::from_secs(2), coordinator_dropped)
                .await
                .expect("coordinator task must stop after dial drop")
                .expect("coordinator drop signal must fire");

            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while weak_conn.upgrade().is_some() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "Arc<Conn> must be dropped (fail_host_key={fail_host_key})"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
}
