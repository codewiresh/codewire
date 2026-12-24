//! Guest-init Unix-socket byte splice for the host-side `pod-runtime` sandbox
//! API proxy (#6978, `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Workspace containers deny `AF_VSOCK` via seccomp. Guest PID 1 listens on a
//! private `0600` Unix socket owned by the workspace user, bind-mounted
//! read-only at `/codewire/run/cw-api.sock`, and splices each accepted stream
//! directly to [`HOSTED_API_PROXY_VSOCK_PORT`] (`7785`) without parsing HTTP
//! or holding any credentials.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio_vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};

use super::{HOSTED_RUN_PATH, create_owned_dir};
use crate::guest::lchown;
use crate::hosted_control::{
    HOSTED_API_PROXY_MAX_CONNS, HOSTED_API_PROXY_VSOCK_PORT, HOSTED_INGRESS_CONNECT,
    HOSTED_INGRESS_IDLE, join_until_idle,
};
use crate::vsock_auth::{VsockRelayPreface, write_preface};

type PrefaceProvider = Arc<dyn Fn() -> io::Result<VsockRelayPreface> + Send + Sync>;

/// Guest-side directory holding the API proxy socket (`0700`, owned by the
/// workspace user).
pub(super) const HOSTED_API_DIR: &str = "/run/codewire/hosted/api";
/// Guest-side socket path bind-mounted read-only at
/// [`codewire_daemon_proto::HOSTED_API_PROXY_SOCKET`].
pub(super) const HOSTED_API_SOCKET_PATH: &str = "/run/codewire/hosted/api/cw-api.sock";
/// Guest-side socket path for Local VMs and BYOM Host VMs inside
/// [`crate::guest::LOCAL_IDENTITY_RUN_PATH`], which is already `rbind,ro`
/// mounted onto `/codewire/run` inside the workspace container (#7193, #7478).
pub(crate) const LOCAL_API_SOCKET_PATH: &str = "/run/codewire/identity-run/cw-api.sock";
/// Mountpoint placeholder file created inside [`HOSTED_RUN_PATH`] so runc can
/// bind-mount [`HOSTED_API_SOCKET_PATH`] read-only onto `/codewire/run/cw-api.sock`.
const CONTAINER_RUN_MOUNTPOINT_NAME: &str = "cw-api.sock";

/// Starts the API proxy relay thread for a hosted Sandbox workspace user and
/// waits until the socket exists with `0600` ownership before the container starts.
pub(super) fn start(uid: u32, gid: u32) -> Result<()> {
    create_owned_dir(Path::new(HOSTED_API_DIR), uid, gid)?;
    ensure_mountpoint_file(Path::new(HOSTED_RUN_PATH).join(CONTAINER_RUN_MOUNTPOINT_NAME))?;
    start_relay_at(
        HOSTED_API_SOCKET_PATH,
        uid,
        gid,
        Some(Arc::new(current_api_proxy_preface)),
    )
}

/// Starts the API proxy relay thread for a Local VM or BYOM Host VM inside
/// `/run/codewire/identity-run/cw-api.sock` (exposed read-only at
/// `/codewire/run/cw-api.sock` inside the workspace container, #7193, #7478).
pub(crate) fn start_local(uid: u32, gid: u32) -> Result<()> {
    let local_dir = Path::new(crate::guest::LOCAL_IDENTITY_RUN_PATH);
    fs::create_dir_all(local_dir)
        .with_context(|| format!("create local API relay dir {}", local_dir.display()))?;
    fs::set_permissions(local_dir, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("set local API relay dir mode {}", local_dir.display()))?;
    start_relay_at(LOCAL_API_SOCKET_PATH, uid, gid, None)
}

fn current_api_proxy_preface() -> io::Result<VsockRelayPreface> {
    crate::guest::checkpoint::with_identity(|identity| {
        VsockRelayPreface::derive(
            &identity.token,
            identity.vm_id,
            identity.generation,
            HOSTED_API_PROXY_VSOCK_PORT,
        )
        .map_err(|error| io::Error::other(format!("derive API proxy relay preface: {error}")))
    })
    .map_err(|error| {
        io::Error::other(format!("read boot identity for API proxy relay: {error:#}"))
    })?
}

fn start_relay_at(
    socket_path: &'static str,
    uid: u32,
    gid: u32,
    preface: Option<PrefaceProvider>,
) -> Result<()> {
    match fs::remove_file(socket_path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(error)
                .with_context(|| format!("remove stale API proxy socket {socket_path}"));
        }
        _ => {}
    }
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    std::thread::Builder::new()
        .name("codewire-hosted-api-relay".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    // The waiting side reports the failure.
                    let _ = ready_tx.send(Err(error.into()));
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match bind_owned_socket(Path::new(socket_path), uid, gid) {
                    Ok(listener) => listener,
                    Err(error) => {
                        // As above.
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                // The receiver waits for exactly this one message.
                let _ = ready_tx.send(Ok(()));
                serve(
                    listener,
                    HOSTED_API_PROXY_MAX_CONNS,
                    preface,
                    dial_host_api_proxy,
                )
                .await;
            });
        })
        .context("spawn the API proxy relay")?;
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .context("wait for the API proxy relay")??;
    Ok(())
}

fn ensure_mountpoint_file(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create mountpoint parent {}", parent.display()))?;
    }
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(error)
                .with_context(|| format!("remove stale mountpoint {}", path.display()));
        }
        _ => {}
    }
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .with_context(|| format!("create mountpoint {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restrict mountpoint mode {}", path.display()))?;
    Ok(())
}

fn bind_owned_socket(socket_path: &Path, uid: u32, gid: u32) -> Result<UnixListener> {
    let listener =
        UnixListener::bind(socket_path).context("bind the hosted API proxy relay socket")?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .context("restrict hosted API proxy relay socket mode")?;
    lchown(socket_path, uid, gid)?;
    Ok(listener)
}

async fn dial_host_api_proxy() -> io::Result<VsockStream> {
    VsockStream::connect(VsockAddr::new(VMADDR_CID_HOST, HOSTED_API_PROXY_VSOCK_PORT)).await
}

async fn serve<D, F, S>(
    listener: UnixListener,
    max_conns: usize,
    preface: Option<PrefaceProvider>,
    dial: D,
) where
    D: Fn() -> F + Send + Sync + 'static,
    F: std::future::Future<Output = io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(max_conns));
    let dial = Arc::new(dial);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // An accept error such as EMFILE would otherwise spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            // Cap exceeded: refuse immediately rather than queueing unbounded connections.
            drop(stream);
            continue;
        };
        let dial = Arc::clone(&dial);
        let preface = preface.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let capability = match preface {
                Some(make_preface) => match make_preface() {
                    Ok(cap) => Some(cap),
                    Err(_) => return,
                },
                None => None,
            };
            let Ok(Ok(mut upstream)) = tokio::time::timeout(HOSTED_INGRESS_CONNECT, dial()).await
            else {
                return;
            };
            if let Some(cap) = capability.as_ref()
                && !matches!(
                    tokio::time::timeout(HOSTED_INGRESS_CONNECT, write_preface(&mut upstream, cap))
                        .await,
                    Ok(Ok(()))
                )
            {
                return;
            }
            // Connection close or idle timeout ends the relay cleanly.
            let _ = join_until_idle(stream, upstream, HOSTED_INGRESS_IDLE).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;

    use super::*;

    #[tokio::test]
    async fn api_relay_splices_bytes_bidirectionally() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client_sock = dir.path().join("cw-api.sock");
        let upstream_sock = dir.path().join("host-7785.sock");

        let upstream_listener = UnixListener::bind(&upstream_sock).expect("bind upstream");
        let echo_task = tokio::spawn(async move {
            let (mut conn, _) = upstream_listener.accept().await.expect("accept upstream");
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).await.expect("read upstream");
            conn.write_all(&buf[..n]).await.expect("write upstream");
            conn.shutdown().await.expect("shutdown upstream");
        });

        let relay_listener = UnixListener::bind(&client_sock).expect("bind relay");
        let target = upstream_sock.clone();
        let relay_task = tokio::spawn(serve(relay_listener, 4, None, move || {
            let target = target.clone();
            async move { UnixStream::connect(target).await }
        }));

        let mut client = UnixStream::connect(&client_sock).await.expect("connect");
        client.write_all(b"hello-vsock-7785").await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed, b"hello-vsock-7785");

        echo_task.await.expect("echo task");
        relay_task.abort();
    }

    #[tokio::test]
    async fn hosted_api_relay_prepends_capability_preface_before_splicing() {
        use uuid::Uuid;

        use crate::vsock_auth::verify_stream_preface;

        let dir = tempfile::tempdir().expect("tempdir");
        let client_sock = dir.path().join("cw-api.sock");
        let upstream_sock = dir.path().join("host-7785.sock");
        let expected_preface = VsockRelayPreface::derive(
            &"k".repeat(64),
            Uuid::from_u128(88),
            2,
            HOSTED_API_PROXY_VSOCK_PORT,
        )
        .expect("derive preface");

        let upstream_listener = UnixListener::bind(&upstream_sock).expect("bind upstream");
        let host_preface = expected_preface.clone();
        let echo_task = tokio::spawn(async move {
            let (mut conn, _) = upstream_listener.accept().await.expect("accept upstream");
            assert!(
                verify_stream_preface(&mut conn, &host_preface, Duration::from_secs(5)).await,
                "relay must prepend valid per-boot capability preface"
            );
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).await.expect("read upstream");
            conn.write_all(&buf[..n]).await.expect("write upstream");
            conn.shutdown().await.expect("shutdown upstream");
        });

        let relay_listener = UnixListener::bind(&client_sock).expect("bind relay");
        let target = upstream_sock.clone();
        let relay_preface: PrefaceProvider = Arc::new(move || Ok(expected_preface.clone()));
        let relay_task = tokio::spawn(serve(relay_listener, 4, Some(relay_preface), move || {
            let target = target.clone();
            async move { UnixStream::connect(target).await }
        }));

        let mut client = UnixStream::connect(&client_sock).await.expect("connect");
        client
            .write_all(b"GET /_codewire/sandbox/self")
            .await
            .expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed, b"GET /_codewire/sandbox/self");

        echo_task.await.expect("echo task");
        relay_task.abort();
    }

    #[test]
    fn local_api_socket_lives_inside_local_identity_run_dir() {
        let local_path = Path::new(LOCAL_API_SOCKET_PATH);
        assert_eq!(
            local_path.parent(),
            Some(Path::new(crate::guest::LOCAL_IDENTITY_RUN_PATH))
        );
        assert_eq!(
            local_path.file_name().and_then(|n| n.to_str()),
            Some("cw-api.sock")
        );
    }
}
