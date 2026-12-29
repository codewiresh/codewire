//! In-sandbox Mesh TCP connections (`cw network connect` and
//! `cw network forward`) through the workspace daemon's owner-only socket.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};

use crate::commands::NetworkForwardArgs;
use crate::commands::progress::terminal_text;
use crate::error_report::with_next_step;
use crate::output::{Capabilities, OutputMode, Role, Status, Style};

type MeshUnixStream = tokio::io::BufReader<UnixStream>;

/// Opens one Mesh TCP stream to `node:port` through the daemon socket,
/// returning the stream only after the daemon confirms `OK\n` (handshake
/// complete).
async fn open_mesh_stream(
    socket: &Path,
    node: &str,
    port: u16,
    command_name: &str,
) -> anyhow::Result<MeshUnixStream> {
    let request = codewire_daemon_proto::mesh_connect_request(node, port).ok_or_else(|| {
        anyhow::anyhow!(
            "either {} is not a Mesh node name or {port} is not a port",
            terminal_text(node)
        )
    })?;
    let stream = UnixStream::connect(socket).await.map_err(|_| {
        anyhow::anyhow!(
            "`cw network {command_name}` works only inside a cloud environment that joined a Mesh network"
        )
    })?;
    let mut stream = tokio::io::BufReader::new(stream);
    stream.get_mut().write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    (&mut stream)
        .take(codewire_daemon_proto::MESH_CONNECT_MAX_LINE as u64)
        .read_line(&mut answer)
        .await?;
    match answer.as_str() {
        "OK\n" => Ok(stream),
        "ERR not_joined\n" => {
            anyhow::bail!("this environment has not joined its Mesh network; `cw info` shows why")
        }
        "ERR unreachable\n" => {
            let safe_node = terminal_text(node);
            Err(with_next_step(
                anyhow::anyhow!(
                    "member {safe_node} did not answer on port {port} in this environment's network \
                     (ensure port {port} is published)"
                ),
                format!("cw ports {safe_node} --publish {port} --access creator"),
            ))
        }
        _ => anyhow::bail!("the workspace daemon refused the connection"),
    }
}

/// Bridges a blocking [`std::io::Read`] onto a detached OS thread so Tokio
/// runtime shutdown never waits on an open stdin stream (such as a pipe or
/// terminal) after the remote peer closes its write half.
pub(super) struct DetachedReader<R> {
    source: Option<R>,
    receiver: Option<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
    pending: Vec<u8>,
    offset: usize,
}

impl<R> DetachedReader<R> {
    pub(super) fn new(source: R) -> Self {
        Self {
            source: Some(source),
            receiver: None,
            pending: Vec::new(),
            offset: 0,
        }
    }
}

fn pump_blocking_reader<R: std::io::Read>(
    mut reader: R,
    sender: &tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>,
) {
    let mut buffer = [0_u8; 8192];
    loop {
        let chunk = match reader.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => Ok(buffer[..read].to_vec()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => Err(error),
        };
        let failed = chunk.is_err();
        if sender.blocking_send(chunk).is_err() || failed {
            return;
        }
    }
}

impl<R> tokio::io::AsyncRead for DetachedReader<R>
where
    R: std::io::Read + Send + Unpin + 'static,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.offset < this.pending.len() {
            let available = this.pending.len() - this.offset;
            let taken = available.min(buf.remaining());
            buf.put_slice(&this.pending[this.offset..this.offset + taken]);
            this.offset += taken;
            if this.offset == this.pending.len() {
                this.pending.clear();
                this.offset = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }

        let rx = match this.receiver.as_mut() {
            Some(rx) => rx,
            None => {
                let Some(source) = this.source.take() else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                if let Err(error) = std::thread::Builder::new()
                    .name("cw-network-connect-stdin".to_owned())
                    .spawn(move || pump_blocking_reader(source, &tx))
                {
                    return std::task::Poll::Ready(Err(error));
                }
                this.receiver.insert(rx)
            }
        };

        match rx.poll_recv(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Ready(Some(Err(error))) => std::task::Poll::Ready(Err(error)),
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                let taken = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..taken]);
                if taken < chunk.len() {
                    this.pending = chunk;
                    this.offset = taken;
                }
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

/// One stream to `port` on the member `node` of this cloud environment's
/// network, through the workspace daemon's owner-only socket (#3350),
/// carried on standard input and output.
pub(crate) async fn network_connect(node: &str, port: u16) -> anyhow::Result<()> {
    network_connect_at(
        Path::new(codewire_daemon_proto::HOSTED_DAEMON_MESH_SOCKET),
        node,
        port,
        DetachedReader::new(std::io::stdin()),
        tokio::io::stdout(),
    )
    .await
}

pub(crate) async fn network_connect_at(
    socket: &Path,
    node: &str,
    port: u16,
    mut input: impl tokio::io::AsyncRead + Unpin,
    mut output: impl tokio::io::AsyncWrite + Unpin,
) -> anyhow::Result<()> {
    let stream = open_mesh_stream(socket, node, port, "connect").await?;
    let (mut from_member, mut to_member) = tokio::io::split(stream);
    let sending = async {
        tokio::io::copy(&mut input, &mut to_member).await?;
        to_member.shutdown().await
    };
    let receiving = async {
        tokio::io::copy(&mut from_member, &mut output).await?;
        output.flush().await
    };
    tokio::pin!(sending);
    tokio::pin!(receiving);

    tokio::select! {
        received = &mut receiving => {
            // The member finished and closed its write half; exit cleanly
            // without blocking on an open stdin.
            received?;
        }
        sent = &mut sending => {
            match sent {
                Ok(()) => {
                    // Stdin reached EOF and we half-closed the write side;
                    // continue draining the member's response until remote EOF.
                    receiving.await?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                    // The member closed first; drain any buffered response.
                    receiving.await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

/// Bind a local loopback TCP listener and forward each connection to `port` on
/// the member `node` of this cloud environment's Mesh network.
pub(crate) async fn network_forward(args: NetworkForwardArgs) -> anyhow::Result<()> {
    let socket = PathBuf::from(codewire_daemon_proto::HOSTED_DAEMON_MESH_SOCKET);
    let local_port = args.local_port.unwrap_or(args.port);
    let listener =
        bind_network_forward(&socket, &args.node, args.port, args.bind, local_port).await?;
    let local_addr = listener.local_addr()?;

    let caps = Capabilities::from_process(OutputMode::Text);
    let style = Style::new(caps.color_stderr, caps.charset);
    eprintln!(
        "{} Forwarding {} {} {}:{}",
        style.status(Status::Done),
        style.paint(Role::Strong, &local_addr.to_string()),
        style.glyph(Status::Next),
        terminal_text(&args.node),
        args.port,
    );
    eprintln!("{}", style.paint(Role::Dim, "Press Ctrl-C to stop."));

    serve_network_forward(listener, socket, args.node, args.port, leave_signal()).await;
    Ok(())
}

/// Validates arguments, probes the target Mesh member/port so unpublished
/// ports fail fast, and binds the local loopback TCP listener.
pub(crate) async fn bind_network_forward(
    socket: &Path,
    node: &str,
    port: u16,
    bind: IpAddr,
    local_port: u16,
) -> anyhow::Result<TcpListener> {
    anyhow::ensure!(
        bind.is_loopback(),
        "bind address {bind} must be a loopback address (such as 127.0.0.1 or ::1)"
    );
    // Probe once before binding so an unpublished port or non-Mesh environment
    // fails immediately with an actionable error.
    let probe = open_mesh_stream(socket, node, port, "forward").await?;
    drop(probe);

    let addr = SocketAddr::new(bind, local_port);
    TcpListener::bind(addr).await.map_err(|err| {
        let suggested = local_port.saturating_add(10_000).max(1024);
        let safe_node = terminal_text(node);
        with_next_step(
            anyhow::anyhow!("local address {addr} is already in use ({err})"),
            format!("cw network forward {safe_node} {port} --local-port {suggested}"),
        )
    })
}

/// Accepts concurrent TCP connections on `listener` and proxies each to
/// `node:port` over `socket` until `shutdown` resolves.
pub(crate) async fn serve_network_forward(
    listener: TcpListener,
    socket: PathBuf,
    node: String,
    port: u16,
    shutdown: impl Future<Output = ()>,
) {
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((local, _peer)) = accepted else {
                    continue;
                };
                // Reap completed connection tasks so JoinSet stays bounded.
                while connections.try_join_next().is_some() {}
                let socket = socket.clone();
                let node = node.clone();
                connections.spawn(async move {
                    if let Err(err) = forward_one(local, &socket, &node, port).await {
                        tracing::debug!(node, port, error = %format!("{err:#}"), "mesh forward connection ended");
                    }
                });
            }
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

async fn forward_one(
    mut local: TcpStream,
    socket: &Path,
    node: &str,
    port: u16,
) -> anyhow::Result<()> {
    // Low-latency forwarding for HTTP keep-alive and WebSocket frames; failure
    // on a platform that disallows TCP_NODELAY is non-fatal.
    let _ = local.set_nodelay(true);
    let mut remote = open_mesh_stream(socket, node, port, "forward").await?;
    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
    Ok(())
}

/// Resolves when the user asks `cw network forward` to stop (Ctrl-C or SIGTERM).
async fn leave_signal() {
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            match &mut terminate {
                Some(sig) => {
                    sig.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

#[cfg(test)]
mod tests;
