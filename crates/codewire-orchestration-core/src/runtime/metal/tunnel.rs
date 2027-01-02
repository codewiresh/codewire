//! Pooled HTTP/2 multiplexed guest vsock tunnels for [`super::MetalDriver`]
//! (#8109).
//!
//! Opens full-duplex `POST /v1/vms/{vm_id}/tunnel/{target}` streams over each
//! worker's persistent mTLS HTTP/2 connection instead of spending a fresh
//! TCP+mTLS handshake on an unpooled HTTP/1.1 `Upgrade` per RPC. Retries once
//! on stale-connection transport errors so worker restarts reconnect cleanly,
//! and falls back to the legacy HTTP/1.1 `Upgrade` route when talking to an
//! older worker (`405`/`501`, or a non-JSON route `404` when the worker lacks
//! the `/tunnel/{target}` route during a rolling upgrade).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Context as _, bail};
use bytes::{Buf as _, Bytes};
use codewire_metal_types::tunnel_slab::AdaptiveBytesSlab;
use codewire_metal_types::types::{METAL_TUNNEL_PROTOCOL, VmPhase};
use futures::SinkExt as _;
use futures::channel::mpsc;
use futures_util::Stream;
use reqwest::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::worker_pool::TunnelTrafficClass;
use crate::runtime::RuntimeStream;

// Bounded in-flight upload chunk queue between `H2TunnelStream` and hyper's H2
// request body stream. Idle and interactive tunnels hold only an 8 KiB slab
// and 0 bytes of download buffer; bulk transfers ramp adaptively up to 256 KiB.
const H2_TUNNEL_UPLOAD_CHANNEL_CAPACITY: usize = 4;
/// Maximum time `open_vm_tunnel` waits for an in-flight live-migration cutover
/// (~50–150 ms pause) to commit on the target worker (#8109 M2 Option 1).
const MIGRATION_CUTOVER_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
const MIGRATION_CUTOVER_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(serde::Deserialize)]
struct WorkerErrorBody {
    error: String,
}

#[derive(Debug)]
struct UnsupportedExecTunnelTargetError {
    detail: String,
}

impl std::fmt::Display for UnsupportedExecTunnelTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for UnsupportedExecTunnelTargetError {}

fn is_unsupported_exec_tunnel_target(status: StatusCode, target: &str, body: &str) -> bool {
    if status != StatusCode::BAD_REQUEST || target != "exec" {
        return false;
    }
    // `cw-metal-worker` wraps `WorkerError::InvalidRequest` in `axum::Json`,
    // which JSON-escapes the quotes around `"exec"` (`\"exec\"`), so decode the
    // JSON envelope before matching the error message.
    let message = serde_json::from_str::<WorkerErrorBody>(body)
        .map(|parsed| parsed.error)
        .unwrap_or_else(|_| body.to_owned());
    if message.to_ascii_lowercase().contains("confidential") {
        return false;
    }
    message.contains("unsupported tunnel target \"exec\"")
}

fn classify_h2_tunnel_not_found(content_type: Option<&str>, body: &str) -> H2TunnelOutcome {
    // `cw-metal-worker` serializes `WorkerError::NotFound` as `axum::Json`
    // (`application/json`, `{"error":"VM ... not found"}`). An older worker
    // without the `POST /v1/vms/{vm_id}/tunnel/{target}` route returns Axum's
    // bare 404 (no JSON error envelope), which must fall back to `/connect/`.
    let is_json = content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
    });
    if is_json
        && let Ok(parsed) = serde_json::from_str::<WorkerErrorBody>(body)
        && !parsed.error.trim().is_empty()
    {
        return H2TunnelOutcome::VmNotFound;
    }
    H2TunnelOutcome::UnsupportedRoute
}

enum H2TunnelOutcome {
    Opened(RuntimeStream),
    VmNotFound,
    MigratingOrPaused,
    UnsupportedRoute,
}

impl MetalDriver {
    /// Open a direct `ExecService` vsock tunnel for a standard non-confidential
    /// VM over the pooled worker H2 connection (`POST /v1/vms/{id}/tunnel/exec`,
    /// #8838). Strictly refuses confidential SEV-SNP (#8399) VMs fail-closed.
    /// Falls back to `"daemon"` ONLY when talking to an older worker during a
    /// rolling upgrade that does not recognize target `"exec"`, and ONLY after
    /// verifying `!rec.confidential`.
    pub(super) async fn open_env_exec_tunnel(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        match self.open_env_tunnel(environment_id, "exec").await {
            Ok(stream) => Ok(stream),
            Err(err) if err.is::<UnsupportedExecTunnelTargetError>() => {
                let vm_id = self.resolve_vm_id_for_env(environment_id).await;
                let Some((_, rec)) = self.find_vm(&vm_id).await? else {
                    bail!("metal VM {vm_id} not found");
                };
                anyhow::ensure!(
                    !rec.confidential,
                    "direct host exec tunnel is disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
                );
                tracing::debug!(
                    environment_id,
                    vm_id = %vm_id,
                    "metal worker does not support /tunnel/exec yet; falling back to /tunnel/daemon"
                );
                self.open_vm_tunnel(&vm_id, "daemon").await
            }
            Err(err) => Err(err),
        }
    }

    /// Open a guest vsock tunnel for `environment_id` without a pre-tunnel
    /// `GET /v1/vms/{vm_id}` round-trip when both `env_vm_index` and
    /// `placement_index` are warm. Falls back to full incarnation resolution
    /// (`resolve_vm_id_for_env`) on cache miss or `404 Not Found` (e.g. after
    /// an in-place checkpoint restore swaps the active `vm_id`, #8549).
    pub(super) async fn open_env_tunnel(
        &self,
        environment_id: &str,
        target: &str,
    ) -> anyhow::Result<RuntimeStream> {
        let cached_vm_id = self
            .env_vm_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(environment_id)
            .cloned();
        let fast_route = match cached_vm_id {
            Some(vm_id) => match self.endpoint_for_vm(&vm_id) {
                Some(node) => Some((vm_id, node)),
                None => self
                    .lookup_cached_endpoint_for_vm(&vm_id)
                    .await
                    .map(|node| (vm_id, node)),
            },
            None => self.lookup_cached_route_for_env(environment_id).await,
        };
        if let Some((vm_id, cached_node)) = fast_route {
            match self.open_h2_tunnel_on(&cached_node, &vm_id, target).await? {
                H2TunnelOutcome::Opened(stream) => return Ok(stream),
                H2TunnelOutcome::UnsupportedRoute => {
                    return self
                        .open_legacy_upgrade_tunnel_on(&cached_node, &vm_id, target)
                        .await;
                }
                H2TunnelOutcome::VmNotFound => {
                    self.forget_vm_endpoint(&vm_id);
                    if !self.is_vm_migrating(&vm_id) {
                        self.forget_env_vm(&vm_id);
                    }
                }
                H2TunnelOutcome::MigratingOrPaused => {
                    self.forget_vm_endpoint(&vm_id);
                }
            }
        }
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        self.open_vm_tunnel(&vm_id, target).await
    }

    pub(super) async fn open_vm_tunnel(
        &self,
        vm_id: &str,
        target: &str,
    ) -> anyhow::Result<RuntimeStream> {
        let cutover_deadline = std::time::Instant::now() + MIGRATION_CUTOVER_RETRY_BUDGET;

        loop {
            // Fast path: when local `placement_index` or shared Valkey route
            // cache already knows the owning worker, open the multiplexed H2
            // stream directly with zero pre-tunnel `GET /v1/vms/{vm_id}` RTT.
            // The worker itself enforces `VmPhase::Running`, epoch fencing,
            // and confidential tunnel refusals.
            let cached_node = match self.endpoint_for_vm(vm_id) {
                Some(node) => Some(node),
                None => self.lookup_cached_endpoint_for_vm(vm_id).await,
            };
            if let Some(ref cached_node) = cached_node {
                match self.open_h2_tunnel_on(cached_node, vm_id, target).await? {
                    H2TunnelOutcome::Opened(stream) => return Ok(stream),
                    H2TunnelOutcome::UnsupportedRoute => {
                        return self
                            .open_legacy_upgrade_tunnel_on(cached_node, vm_id, target)
                            .await;
                    }
                    H2TunnelOutcome::VmNotFound => {
                        self.forget_vm_endpoint(vm_id);
                    }
                    H2TunnelOutcome::MigratingOrPaused => {
                        self.forget_vm_endpoint(vm_id);
                        if std::time::Instant::now() < cutover_deadline {
                            tokio::time::sleep(MIGRATION_CUTOVER_POLL_INTERVAL).await;
                            continue;
                        }
                    }
                }
            }

            let found = self.find_vm(vm_id).await?;
            let Some((node_name, rec)) = found else {
                if self.is_vm_migrating(vm_id) && std::time::Instant::now() < cutover_deadline {
                    tokio::time::sleep(MIGRATION_CUTOVER_POLL_INTERVAL).await;
                    continue;
                }
                bail!("metal VM {vm_id} not found");
            };
            if matches!(rec.phase, VmPhase::Migrating | VmPhase::Paused)
                && std::time::Instant::now() < cutover_deadline
            {
                tokio::time::sleep(MIGRATION_CUTOVER_POLL_INTERVAL).await;
                continue;
            }
            anyhow::ensure!(
                rec.phase == VmPhase::Running,
                "metal VM {vm_id} is in phase {} (expected running)",
                rec.phase.as_str()
            );
            match self.open_h2_tunnel_on(&node_name, vm_id, target).await? {
                H2TunnelOutcome::Opened(stream) => return Ok(stream),
                H2TunnelOutcome::UnsupportedRoute => {
                    return self
                        .open_legacy_upgrade_tunnel_on(&node_name, vm_id, target)
                        .await;
                }
                H2TunnelOutcome::VmNotFound | H2TunnelOutcome::MigratingOrPaused => {
                    self.forget_vm_endpoint(vm_id);
                    if std::time::Instant::now() < cutover_deadline {
                        tokio::time::sleep(MIGRATION_CUTOVER_POLL_INTERVAL).await;
                        continue;
                    }
                    bail!("metal VM {vm_id} not found");
                }
            }
        }
    }

    async fn open_h2_tunnel_on(
        &self,
        node_name: &str,
        vm_id: &str,
        target: &str,
    ) -> anyhow::Result<H2TunnelOutcome> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow::anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/tunnel/{target}",
            ep.base_url.trim_end_matches('/')
        );

        // Retry once on connection-level transport error so a stale pooled
        // HTTP/2 connection (e.g. after worker restart or GOAWAY) reconnects
        // cleanly without surfacing a transient failure to the caller.
        let traffic_class = TunnelTrafficClass::for_target(target);
        let capability_token = self
            .resolve_tunnel_capability_header(node_name, vm_id, target)
            .await?;
        for attempt in 0..2 {
            let (req_tx, req_rx) =
                mpsc::channel::<Result<Bytes, io::Error>>(H2_TUNNEL_UPLOAD_CHANNEL_CAPACITY);
            let body = reqwest::Body::wrap_stream(req_rx);
            let mut req_builder = self
                .worker_pool
                .h2_tunnel_client(traffic_class)
                .post(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
            if let Some(ref cap_tok) = capability_token {
                req_builder = req_builder.header(
                    codewire_metal_types::capability::CAPABILITY_TOKEN_HEADER,
                    cap_tok,
                );
            }
            let send_fut = req_builder.body(body).send();

            let resp = match tokio::time::timeout(self.config.request_timeout, send_fut).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) if attempt == 0 && is_reconnectable_h2_error(&err) => {
                    tracing::debug!(
                        vm_id,
                        target,
                        node = %ep.node_name,
                        error = %err,
                        "pooled metal H2 tunnel connection reset; reconnecting"
                    );
                    continue;
                }
                Ok(Err(err)) => {
                    return Err(err).with_context(|| format!("POST {url} (metal H2 tunnel)"));
                }
                Err(_) => {
                    bail!("timed out opening metal H2 tunnel POST {url}");
                }
            };

            let status = resp.status();
            if status == StatusCode::OK {
                return Ok(H2TunnelOutcome::Opened(bridge_h2_tunnel_stream(
                    req_tx, resp,
                )));
            }
            if status == StatusCode::NOT_FOUND {
                let content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body_text = resp.text().await.unwrap_or_default();
                return Ok(classify_h2_tunnel_not_found(
                    content_type.as_deref(),
                    &body_text,
                ));
            }
            if status == StatusCode::CONFLICT {
                return Ok(H2TunnelOutcome::MigratingOrPaused);
            }
            if matches!(
                status,
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
            ) {
                return Ok(H2TunnelOutcome::UnsupportedRoute);
            }
            let body_text = resp.text().await.unwrap_or_default();
            let detail = format!("metal VM H2 tunnel POST {url} returned {status}: {body_text}");
            if is_unsupported_exec_tunnel_target(status, target, &body_text) {
                return Err(anyhow::Error::new(UnsupportedExecTunnelTargetError {
                    detail,
                }));
            }
            bail!("{detail}");
        }

        bail!("metal VM H2 tunnel POST {url} failed after reconnect retry")
    }

    async fn open_legacy_upgrade_tunnel_on(
        &self,
        node_name: &str,
        vm_id: &str,
        target: &str,
    ) -> anyhow::Result<RuntimeStream> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow::anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/connect/{target}",
            ep.base_url.trim_end_matches('/')
        );
        let capability_token = self
            .resolve_tunnel_capability_header(node_name, vm_id, target)
            .await?;
        let mut req_builder = self
            .worker_pool
            .legacy_upgrade_client()
            .get(&url)
            .version(reqwest::Version::HTTP_11)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .header(reqwest::header::CONNECTION, "upgrade")
            .header(reqwest::header::UPGRADE, METAL_TUNNEL_PROTOCOL);
        if let Some(ref cap_tok) = capability_token {
            req_builder = req_builder.header(
                codewire_metal_types::capability::CAPABILITY_TOKEN_HEADER,
                cap_tok,
            );
        }
        let resp = req_builder
            .send()
            .await
            .with_context(|| format!("GET {url} (upgrade {METAL_TUNNEL_PROTOCOL})"))?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let detail = format!("metal VM tunnel GET {url} returned {status}: {body}");
            if is_unsupported_exec_tunnel_target(status, target, &body) {
                return Err(anyhow::Error::new(UnsupportedExecTunnelTargetError {
                    detail,
                }));
            }
            bail!("{detail}");
        }
        let upgraded = resp
            .upgrade()
            .await
            .with_context(|| format!("upgrade stream for {url}"))?;
        Ok(RuntimeStream::from_stream(upgraded))
    }
}

fn is_reconnectable_h2_error(err: &reqwest::Error) -> bool {
    err.is_connect() || err.is_request() || err.is_body()
}

fn bridge_h2_tunnel_stream(
    req_tx: mpsc::Sender<Result<Bytes, io::Error>>,
    resp: reqwest::Response,
) -> RuntimeStream {
    RuntimeStream::from_stream(H2TunnelStream::new(req_tx, Box::pin(resp.bytes_stream())))
}

/// Direct `AsyncRead`/`AsyncWrite` adapter over a full-duplex HTTP/2 tunnel
/// stream. Eliminates the intermediate `tokio::io::duplex` buffer and bridge
/// task, using an [`AdaptiveBytesSlab`] (8 KiB -> 256 KiB) for uploads and
/// zero-copy `Bytes` slicing for downloads.
struct H2TunnelStream {
    upload_tx: mpsc::Sender<Result<Bytes, io::Error>>,
    upload_slab: AdaptiveBytesSlab,
    download_stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    download_remainder: Bytes,
}

impl H2TunnelStream {
    fn new(
        upload_tx: mpsc::Sender<Result<Bytes, io::Error>>,
        download_stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    ) -> Self {
        Self {
            upload_tx,
            upload_slab: AdaptiveBytesSlab::new(),
            download_stream,
            download_remainder: Bytes::new(),
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.download_remainder.is_empty() {
                let to_copy = self.download_remainder.len().min(buf.remaining());
                buf.put_slice(&self.download_remainder[..to_copy]);
                self.download_remainder.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            match self.download_stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..to_copy]);
                    if to_copy < chunk.len() {
                        self.download_remainder = chunk.slice(to_copy..);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.upload_tx.poll_ready_unpin(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "metal H2 tunnel upload stream closed",
                )));
            }
            Poll::Ready(Ok(())) => {}
        }

        let chunk = self.upload_slab.copy_chunk(buf);
        let written = chunk.len();
        if self.upload_tx.start_send_unpin(Ok(chunk)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "metal H2 tunnel upload stream closed",
            )));
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.upload_tx.poll_flush_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "metal H2 tunnel upload stream closed",
            ))),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.upload_tx.poll_close_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
#[path = "tunnel_tests.rs"]
mod tunnel_tests;
