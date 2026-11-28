//! Raw SSH proxy: Rust port of `environment_ssh_proxy.go`.

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use codewire_daemon_bridge::client::DaemonClient;
use codewire_daemon_bridge::drain::{Restart, RestartSignal};
use codewire_daemon_proto::daemon::v1::DaemonState;
use codewire_server_core::AppError;
use codewire_server_core::org_deletion::{
    RuntimeMutationOutcome, run_environment_runtime_mutation_with_outcome,
};
use codewire_server_core::revocation::Revocation;
use futures_util::{Sink, SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;
use uuid::Uuid;

use super::ApiState;
use super::prepare::{json_response, plain_error};
use super::proxy::{resolve_running_sandbox_target, resolve_running_sandbox_target_for_role};
use super::socket_fence::{SocketRevoked, revoked_close, site};
use super::socket_keepalive::{ping, pings};
use super::terminal::{
    admit_socket_request, authenticate_socket_request, require_sandbox_claim_ready,
};
use crate::runtime::{Placement, RuntimeDriver, RuntimeStream};
use crate::worker::workspace_binding::environment_daemon_credential;

const DAEMON_HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Deserialize)]
pub struct SshProxyQuery {
    #[serde(default)]
    ticket: String,
}

#[derive(Debug, Serialize)]
pub struct SshProxyCheckResponse {
    available: bool,
    shim_healthy: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    shim_error: String,
}

/// `GET /api/v1/organizations/{org_id}/environments/{env_id}/ssh-proxy`
/// — WebSocket-to-sidecar SSH byte bridge.
pub async fn ssh_proxy_websocket(
    State(state): State<ApiState>,
    Path((org_id, env_id)): Path<(String, String)>,
    Query(query): Query<SshProxyQuery>,
    request: Request<Body>,
) -> Response {
    let headers = request.headers().clone();
    let admission = match admit_socket_request(&state, &headers, &query.ticket).await {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let (mut parts, _body) = request.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };

    let target =
        match resolve_running_sandbox_target(&state, &admission.user, &org_id, &env_id).await {
            Ok(target) => target,
            Err((status, msg)) => return ssh_error(status, msg),
        };
    let credential = admission.credential.clone();
    let (user, revoked) = match admission
        .fence(
            &state.auth,
            &state.pool,
            &state.revocation,
            &org_id,
            site("ssh_proxy", &target.environment_id),
        )
        .await
    {
        Ok(fenced) => fenced,
        Err(status) => return ssh_error(status, r#"{"error":"access revoked"}"#),
    };

    let Some(runtime) = state.runtime.clone() else {
        return ssh_error(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"sandbox backend not configured"}"#,
        );
    };
    let placement = Placement::new(&target.namespace);
    if let Err(msg) =
        require_sandbox_claim_ready(runtime.as_ref(), &placement, &target.environment_id).await
    {
        return ssh_error(StatusCode::SERVICE_UNAVAILABLE, &msg);
    }

    let connect = {
        let environment_id = target.environment_id.clone();
        async move { runtime.ssh_stream(&placement, &environment_id).await }
    };
    let stream = match open_fenced_ssh_stream(
        &state.pool,
        &org_id,
        &target.environment_id,
        &state.lease_owner,
        connect,
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            tracing::info!(error = %err, env = %target.environment_id, namespace = %target.namespace, "ssh-proxy: workspace SSH connect failed");
            return ssh_error(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"sshd not available","tier":"fallback"}"#,
            );
        }
        Err(error) => return error.into_response(),
    };

    let attempt_id = Uuid::new_v4().to_string();
    tracing::info!(
        attempt_id,
        env = %target.environment_id,
        namespace = %target.namespace,
        user_id = %user.user_id,
        "ssh-proxy: connected"
    );

    let restart = state.drain.signal(Restart::Deadline);
    ws.protocols(["ssh"]).on_upgrade(move |socket| async move {
        // The audit log's session lasts as long as this one.
        let _audit = crate::connect::audit::open_access(
            &state,
            Some(&credential),
            &user,
            &headers,
            &target.environment_id,
            crate::audit::Surface::Ssh,
        )
        .await;
        ssh_proxy_session(
            socket,
            stream,
            attempt_id,
            target.environment_id,
            revoked,
            restart,
        )
        .await;
    })
}

/// Open the workspace daemon's SSH stream behind the environment runtime fence.
///
/// The port-forward runs in the shared runtime-mutation owner task, so a
/// client that leaves mid-connect cannot strand the lease. An opened stream
/// releases it; a failed port-forward retains
/// `environment_runtime_dispatch_ambiguous` evidence. A stream opened after the
/// client left still releases the lease and is then dropped, which closes it.
///
/// A fenced process neither starts a port-forward nor waits on one: the
/// abandoned-leases sweep may count it as gone (#4523). One that fences while
/// the port-forward opens stops it, and the lease needs resolution.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
async fn open_fenced_ssh_stream<S, F>(
    pool: &PgPool,
    org_id: &str,
    environment_id: &str,
    lease_owner: &crate::lease_owner::LeaseOwner,
    connect: F,
) -> Result<anyhow::Result<S>, AppError>
where
    F: Future<Output = anyhow::Result<S>> + Send + 'static,
    S: Send + 'static,
{
    let fenced = lease_owner.admit()?;
    run_environment_runtime_mutation_with_outcome(pool, org_id, environment_id, async move {
        let stream = tokio::select! {
            biased;
            () = fenced => Err(anyhow::anyhow!("this Codewire server fenced")),
            stream = connect => stream,
        };
        if stream.is_ok() {
            RuntimeMutationOutcome::release(stream)
        } else {
            RuntimeMutationOutcome::resolution_required(
                "environment_runtime_dispatch_ambiguous",
                stream,
            )
        }
    })
    .await
}

/// `GET /api/v1/organizations/{org_id}/environments/{env_id}/ssh-proxy/check`
/// — sidecar SSH + workspace shim availability probe.
pub async fn ssh_proxy_check(
    State(state): State<ApiState>,
    Path((org_id, env_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let user = match authenticate_socket_request(&state, &headers, "").await {
        Ok(user) => user,
        Err(response) => return response,
    };

    let Some(runtime) = state.runtime.as_deref() else {
        return check_response(false, false, "");
    };

    let target =
        match resolve_running_sandbox_target_for_role(&state, &user, &org_id, &env_id, "viewer")
            .await
        {
            Ok(target) => target,
            Err((StatusCode::BAD_REQUEST, _)) => return check_response(false, false, ""),
            Err((StatusCode::SERVICE_UNAVAILABLE, "sandbox backend not found")) => {
                return check_response(false, false, "");
            }
            Err((status, msg)) => return ssh_error(status, msg),
        };

    let placement = Placement::new(&target.namespace);
    if require_sandbox_claim_ready(runtime, &placement, &target.environment_id)
        .await
        .is_err()
    {
        return check_response(false, false, "");
    }

    if runtime
        .ssh_stream(&placement, &target.environment_id)
        .await
        .is_err()
    {
        return check_response(false, false, "");
    }

    let (shim_healthy, shim_error) = probe_shim_health(
        runtime,
        &placement,
        &state.pool,
        &target.environment_id,
        &state.session_secret,
    )
    .await;
    if !shim_error.is_empty() {
        tracing::warn!(env = %target.environment_id, error = %shim_error, "ssh-proxy-check: shim probe failed");
    }
    tracing::info!(
        env = %target.environment_id,
        namespace = %target.namespace,
        ssh_available = true,
        shim_healthy,
        "ssh-proxy-check: result"
    );

    check_response(true, shim_healthy, &shim_error)
}

/// The SSH server's bytes to the client until they end, then a 1000 close.
/// The client is pinged every 30 s, so a quiet shell is never silent on the
/// wire (#6100). A revocation closes with 1008 (#3586), and this replica's
/// drain deadline with 1012, so the client knows to connect again (#6100):
/// the SSH connection lives in this replica and cannot move.
async fn to_client<Tx>(
    mut ws_tx: Tx,
    mut tcp_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    revoked: impl Future<Output = Revocation>,
    restart: RestartSignal,
) where
    Tx: Sink<Message> + Unpin,
{
    tokio::pin!(revoked);
    let mut restart = restart;
    let mut keepalive = pings();
    loop {
        // The client may already be gone when a close is sent; the session
        // ends either way.
        tokio::select! {
            biased;
            revocation = &mut revoked => {
                let _ = ws_tx.send(revoked_close(revocation)).await;
                return;
            }
            () = &mut restart => {
                let _ = ws_tx.send(Message::Close(Some(CloseFrame {
                    code: 1012,
                    reason: "server restarting; connect again".into(),
                }))).await;
                return;
            }
            next = tcp_rx.recv() => {
                let Some(bytes) = next else { break };
                if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                    return;
                }
            }
            _ = keepalive.tick() => {
                if ws_tx.send(ping()).await.is_err() {
                    return;
                }
            }
        }
    }
    let _ = ws_tx
        .send(Message::Close(Some(CloseFrame {
            code: 1000,
            reason: "ssh session ended".into(),
        })))
        .await;
}

async fn ssh_proxy_session(
    socket: WebSocket,
    stream: RuntimeStream,
    attempt_id: String,
    env_id: String,
    revoked: SocketRevoked,
    restart: RestartSignal,
) {
    let (ws_tx, mut ws_rx) = socket.split();
    let (tcp_tx, tcp_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (ws_to_tcp_tx, mut ws_to_tcp_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    // This task owns the socket's sink, so it sends the close on a
    // revocation or at the drain deadline; its end then ends the session and
    // drops the SSH stream.
    let mut tcp_read_task = tokio::spawn(to_client(ws_tx, tcp_rx, revoked.into_future(), restart));

    let mut ws_read_task = tokio::spawn(async move {
        while let Some(next) = ws_rx.next().await {
            let Ok(msg) = next else {
                break;
            };
            match msg {
                Message::Binary(bytes) => {
                    if ws_to_tcp_tx.send(bytes.to_vec()).is_err() {
                        break;
                    }
                }
                Message::Text(text) => {
                    if ws_to_tcp_tx
                        .send(text.as_str().as_bytes().to_vec())
                        .is_err()
                    {
                        break;
                    }
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => {}
            }
        }
    });

    let (stream, _connection_guard) = stream.into_parts();
    let (mut tcp_reader, mut tcp_writer) = tokio::io::split(stream);

    let mut bridge_task = tokio::spawn(async move {
        let mut buf = [0u8; 32 * 1024];
        loop {
            tokio::select! {
                read = tcp_reader.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tcp_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
                Some(bytes) = ws_to_tcp_rx.recv() => {
                    if write_ssh_proxy_bytes(&mut tcp_writer, &bytes).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    tokio::select! {
        _ = &mut bridge_task => {
            ws_read_task.abort();
            let _ = tcp_read_task.await;
        }
        _ = &mut ws_read_task => {
            bridge_task.abort();
            tcp_read_task.abort();
        }
        _ = &mut tcp_read_task => {
            ws_read_task.abort();
            bridge_task.abort();
        }
    }

    tracing::info!(attempt_id, env = %env_id, "ssh-proxy: session ended");
}

async fn write_ssh_proxy_bytes<W>(writer: &mut W, bytes: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    writer.write_all(bytes).await?;
    writer.flush().await
}

async fn probe_shim_health(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    pool: &sqlx::PgPool,
    env_id: &str,
    session_secret: &str,
) -> (bool, String) {
    let stream = match runtime.daemon_stream(placement, env_id).await {
        Ok(stream) => stream,
        Err(err) => return (false, format!("port-forward: {err}")),
    };
    // The live binding decides the credential (design §7), never a name.
    let token =
        match environment_daemon_credential(pool, Some(runtime), session_secret, env_id).await {
            Ok(token) => token,
            Err(_) => return (false, "authorize daemon health probe".into()),
        };
    let channel = match daemon_channel_from_port_forward(stream).await {
        Ok(channel) => channel,
        Err(error) => return (false, format!("daemon transport: {error}")),
    };
    let client = match DaemonClient::from_channel(channel, token) {
        Ok(client) => client,
        Err(_) => return (false, "authorize daemon health client".into()),
    };
    let health = match client.get_health().await {
        Ok(health) => health,
        Err(error) => return (false, format!("daemon GetHealth: {error}")),
    };
    daemon_health_result(health.state, &health.message)
}

async fn daemon_channel_from_port_forward(stream: RuntimeStream) -> anyhow::Result<Channel> {
    let stream = Arc::new(Mutex::new(Some(stream)));
    let connector = service_fn(move |_| {
        let stream = Arc::clone(&stream);
        async move {
            stream.lock().await.take().map(TokioIo::new).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "daemon port-forward stream already consumed",
                )
            })
        }
    });
    Endpoint::from_static("http://hosted-daemon.internal")
        .connect_timeout(DAEMON_HEALTH_PROBE_TIMEOUT)
        .timeout(DAEMON_HEALTH_PROBE_TIMEOUT)
        .executor(codewire_server_core::span_free::DetachedExecutor)
        .connect_with_connector(connector)
        .await
        .map_err(Into::into)
}

fn daemon_health_result(state: i32, message: &str) -> (bool, String) {
    let state = DaemonState::try_from(state).unwrap_or(DaemonState::Unspecified);
    if state == DaemonState::Ready {
        (true, String::new())
    } else {
        (false, format!("daemon state {state:?}: {message}"))
    }
}

fn check_response(available: bool, shim_healthy: bool, shim_error: &str) -> Response {
    json_response(
        StatusCode::OK,
        &SshProxyCheckResponse {
            available,
            shim_healthy,
            shim_error: shim_error.to_string(),
        },
    )
}

fn ssh_error(status: StatusCode, body: &str) -> Response {
    plain_error(status, body)
}

#[cfg(test)]
mod database_tests;

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::AsyncWrite;

    use super::{DaemonState, daemon_health_result, write_ssh_proxy_bytes};

    #[test]
    fn typed_daemon_health_accepts_only_ready_state() {
        assert_eq!(
            daemon_health_result(DaemonState::Ready as i32, "ready"),
            (true, String::new())
        );
        assert_eq!(
            daemon_health_result(DaemonState::Unhealthy as i32, "filesystem unavailable"),
            (
                false,
                "daemon state Unhealthy: filesystem unavailable".into()
            )
        );
    }

    #[tokio::test]
    async fn ssh_proxy_flushes_each_websocket_frame_to_stream() {
        let mut writer = FlushCountingWriter::default();

        write_ssh_proxy_bytes(&mut writer, b"SSH-2.0-OpenSSH_10.3\r\n")
            .await
            .expect("write banner");
        write_ssh_proxy_bytes(&mut writer, b"kexinit")
            .await
            .expect("write kex");

        assert_eq!(writer.bytes, b"SSH-2.0-OpenSSH_10.3\r\nkexinit");
        assert_eq!(writer.flushes, 2);
    }

    #[derive(Default)]
    struct FlushCountingWriter {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl AsyncWrite for FlushCountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.bytes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// `to_client` against a client whose received messages land on the
    /// returned receiver; the SSH server's bytes go in on the sender.
    fn client(
        restart: tokio::sync::oneshot::Receiver<()>,
    ) -> (
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        futures::channel::mpsc::Receiver<super::Message>,
        tokio::task::JoinHandle<()>,
    ) {
        let (to_client_tx, received) = futures::channel::mpsc::channel(8);
        let (bytes, tcp_rx) = tokio::sync::mpsc::unbounded_channel();
        let restart: super::RestartSignal = Box::pin(async move {
            let _ = restart.await;
        });
        let task = tokio::spawn(super::to_client(
            to_client_tx,
            tcp_rx,
            std::future::pending(),
            restart,
        ));
        (bytes, received, task)
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_ssh_session_is_pinged_every_30_seconds() {
        use futures_util::StreamExt as _;
        let (_restart, restarted) = tokio::sync::oneshot::channel();
        let (_bytes, mut received, _task) = client(restarted);
        let started = tokio::time::Instant::now();
        let every = crate::api::socket_keepalive::PING_EVERY;
        for n in 1..=2 {
            let message =
                tokio::time::timeout(every + std::time::Duration::from_secs(1), received.next())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(matches!(message, super::Message::Ping(_)), "{message:?}");
            assert_eq!(started.elapsed(), n * every);
        }
    }

    #[tokio::test]
    async fn the_drain_deadline_closes_with_1012_and_says_to_connect_again() {
        use futures_util::StreamExt as _;
        let (restart, restarted) = tokio::sync::oneshot::channel();
        let (bytes, mut received, task) = client(restarted);
        bytes.send(b"SSH-2.0-test".to_vec()).unwrap();
        let wait = std::time::Duration::from_secs(10);
        let first = tokio::time::timeout(wait, received.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            first,
            super::Message::Binary(b"SSH-2.0-test".to_vec().into())
        );
        restart.send(()).unwrap();
        let close = tokio::time::timeout(wait, received.next())
            .await
            .unwrap()
            .unwrap();
        let super::Message::Close(Some(frame)) = close else {
            panic!("expected a close, got {close:?}");
        };
        assert_eq!(frame.code, 1012);
        assert_eq!(frame.reason.as_str(), "server restarting; connect again");
        tokio::time::timeout(wait, task).await.unwrap().unwrap();
    }
}
