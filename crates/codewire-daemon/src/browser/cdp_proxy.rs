//! Peer-UID-authenticated loopback TCP proxy for managed browser CDP
//! (`127.0.0.1:9222`).
//!
//! Verifies every accepted local TCP connection's owning UID via Linux
//! `NETLINK_SOCK_DIAG` (`idiag_uid == allowed_uid`) in the workload's network
//! namespace before opening an upstream connection to Chromium.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::Config;
use crate::forward::WorkloadSockets;

#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;

/// Running peer-UID-authenticated loopback TCP proxy for CDP.
///
/// Dropping this handle aborts the accept loop and releases the listening
/// socket.
pub(super) struct CdpLoopbackProxy {
    #[cfg(test)]
    local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl CdpLoopbackProxy {
    /// Attempts to start a peer-UID-authenticated proxy on `127.0.0.1:{port}`
    /// forwarding authorized connections to `[::1]:{port}`.
    ///
    /// Returns `Ok(None)` when IPv6 loopback is unavailable in the workload
    /// network namespace or when `127.0.0.1:{port}` is already occupied (for
    /// example by a test's mock CDP server).
    pub(super) async fn try_start_ipv4_to_ipv6(
        config: &Config,
        sockets: &WorkloadSockets,
        port: u16,
        allowed_uid: u32,
    ) -> io::Result<Option<Self>> {
        // Confirm IPv6 loopback is available before moving Chromium to ::1.
        let ipv6_probe = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        if sockets.bind(config, ipv6_probe).await.is_err() {
            return Ok(None);
        }

        let listen_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = match sockets.bind(config, listen_addr).await {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => return Ok(None),
            Err(error) => return Err(error),
        };
        let upstream = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let proxy = Self::spawn_with_listener(
            listener,
            config.clone(),
            sockets.clone(),
            upstream,
            allowed_uid,
        )
        .await?;
        Ok(Some(proxy))
    }

    pub(super) async fn spawn_with_listener(
        listener: TcpListener,
        config: Config,
        sockets: WorkloadSockets,
        upstream: SocketAddr,
        allowed_uid: u32,
    ) -> io::Result<Self> {
        #[cfg(test)]
        let local_addr = listener.local_addr()?;
        #[cfg(target_os = "linux")]
        let diag_fd = match sockets.open_sock_diag(&config).await {
            Ok(fd) => Some(Arc::new(std::sync::Mutex::new(fd))),
            Err(error) if crate::loopback_peer::is_sock_diag_unavailable(&error) => None,
            Err(error) => return Err(error),
        };

        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut client, peer_addr)) => {
                        #[cfg(target_os = "linux")]
                        let authorized = match diag_fd.as_ref() {
                            Some(fd) => {
                                let guard =
                                    fd.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                crate::loopback_peer::is_authorized_tcp_peer_in_netns(
                                    Some(guard.as_fd()),
                                    &client,
                                    peer_addr,
                                    allowed_uid,
                                )
                            }
                            None => crate::loopback_peer::is_authorized_tcp_peer_in_netns(
                                None,
                                &client,
                                peer_addr,
                                allowed_uid,
                            ),
                        };
                        #[cfg(not(target_os = "linux"))]
                        let authorized = {
                            let _ = allowed_uid;
                            peer_addr.ip().is_loopback()
                        };
                        if !authorized {
                            continue;
                        }
                        let config = config.clone();
                        let sockets = sockets.clone();
                        tokio::spawn(async move {
                            let Ok(mut target) = sockets.connect(&config, upstream).await else {
                                return;
                            };
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        });

        Ok(Self {
            #[cfg(test)]
            local_addr,
            task,
        })
    }

    #[cfg(test)]
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for CdpLoopbackProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::*;
    use crate::browser::lifecycle_tests::config;

    async fn mock_cdp_upstream() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = hits.clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"Browser":"Chrome/156.0"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (addr, hits, task)
    }

    #[tokio::test]
    async fn cdp_proxy_rejects_unauthorized_peer_uid_and_admits_owner() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = config(temp.path());
        let sockets = WorkloadSockets::default();
        let (upstream_addr, hits, upstream_task) = mock_cdp_upstream().await;
        let my_uid = crate::loopback_peer::current_euid();

        // Unauthorized peer UID: proxy must close the socket without touching upstream.
        let denied_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let denied_proxy = CdpLoopbackProxy::spawn_with_listener(
            denied_listener,
            cfg.clone(),
            sockets.clone(),
            upstream_addr,
            my_uid.wrapping_add(1),
        )
        .await
        .unwrap();

        let mut stream = TcpStream::connect(denied_proxy.local_addr()).await.unwrap();
        let _ = stream
            .write_all(
                b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await;
        let mut reply = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply))
            .await
            .expect("unauthorized CDP peer must be disconnected promptly");
        assert!(
            read.is_err() || reply.is_empty(),
            "unauthorized peer must receive no CDP data, got: {:?}",
            String::from_utf8_lossy(&reply)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        drop(denied_proxy);

        // Authorized peer UID: proxy forwards request and returns 200 OK.
        let allowed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let allowed_proxy = CdpLoopbackProxy::spawn_with_listener(
            allowed_listener,
            cfg,
            sockets,
            upstream_addr,
            my_uid,
        )
        .await
        .unwrap();

        let mut stream = TcpStream::connect(allowed_proxy.local_addr())
            .await
            .unwrap();
        stream
            .write_all(
                b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply))
            .await
            .expect("authorized CDP request must complete")
            .unwrap();
        assert!(
            reply.starts_with(b"HTTP/1.1 200 OK"),
            "authorized peer must reach CDP upstream, got: {}",
            String::from_utf8_lossy(&reply)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        drop(allowed_proxy);
        upstream_task.abort();
    }
}
