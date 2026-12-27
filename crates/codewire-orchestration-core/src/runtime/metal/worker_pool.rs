//! Persistent multiplexed HTTP/2 worker connection pool and push-based
//! capacity watcher for [`super::MetalDriver`] (#8837).
//!
//! For TLS/mTLS endpoints (`https://`), each orchestration pod maintains ONE
//! persistent mTLS HTTP/2 connection per configured `cw-metal-worker` node
//! (100 workers = 100 idle connections) shared across control RPCs, multiplexed
//! H2 vsock stream tunnels (`POST /v1/vms/{id}/tunnel/{target}`), and the
//! push-based capacity watch stream (`GET /v1/capacity/watch`). Plaintext
//! `http://` endpoints (local tests) keep `Auto` for HTTP/1.1 mock control
//! compatibility and `h2c` prior knowledge for H2 tunnels.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use codewire_metal_worker::types::NodeCapacity;
use futures_util::StreamExt as _;
use reqwest::StatusCode;
use tokio::task::JoinHandle;

use super::config::MetalDriverConfig;
use super::scheduler::MetalScheduler;
use super::tls;

const WATCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WATCH_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(2);
const MAX_NDJSON_LINE_BYTES: usize = 512 * 1024;

/// Persistent multiplexed H2 worker pool and background capacity watcher
/// lifecycle guard owned by [`super::MetalDriver`].
pub(super) struct MetalWorkerPool {
    /// Control-plane client. For `https://` endpoints, shares the exact same
    /// underlying persistent mTLS HTTP/2 connection pool as `h2_tunnel_client`.
    control_client: reqwest::Client,
    /// HTTP/2-multiplexed streaming client (no whole-request body timeout) for
    /// `POST /v1/vms/{id}/tunnel/{target}` and `GET /v1/capacity/watch`.
    h2_tunnel_client: reqwest::Client,
    /// Legacy HTTP/1.1-only client kept strictly for rolling-upgrade fallback
    /// to `GET /v1/vms/{id}/connect/{target}`.
    legacy_upgrade_client: reqwest::Client,
    shutdown: Arc<AtomicBool>,
    watcher_handles: Vec<JoinHandle<()>>,
}

impl MetalWorkerPool {
    pub(super) fn new(
        config: &MetalDriverConfig,
        scheduler: Arc<MetalScheduler>,
    ) -> anyhow::Result<Self> {
        let all_plaintext = config.tls.is_none()
            && config
                .endpoints
                .iter()
                .all(|ep| ep.base_url.starts_with("http://"));

        // Control RPCs carry a bounded `config.request_timeout` while H2
        // tunnels and `/v1/capacity/watch` streams use no whole-request body
        // timeout. Both maintain persistent multiplexed mTLS HTTP/2
        // connections per worker (with `h2c` prior knowledge for plaintext
        // local test tunnels).
        let control_client =
            tls::build_metal_http_client(config.request_timeout, config.tls.as_ref())?;
        let h2_tunnel_client = tls::build_metal_h2_tunnel_http_client(
            config.request_timeout,
            all_plaintext,
            config.tls.as_ref(),
        )?;

        let legacy_upgrade_client =
            tls::build_metal_tunnel_http_client(config.request_timeout, config.tls.as_ref())?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut watcher_handles = Vec::new();

        // Pre-warm each worker's persistent H2 connections and subscribe to
        // push-based capacity heartbeats whenever constructed inside a Tokio runtime.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            for (idx, ep) in config.endpoints.iter().enumerate() {
                let watch_client = h2_tunnel_client.clone();
                let prewarm_control_client = control_client.clone();
                let base_url = ep.base_url.trim_end_matches('/').to_owned();
                let node_name = ep.node_name.clone();
                let auth_token = config.auth_token.clone();
                let scheduler = Arc::clone(&scheduler);
                let shutdown_flag = Arc::clone(&shutdown);
                watcher_handles.push(handle.spawn(async move {
                    // Best-effort H2 TCP+mTLS pre-warm on the control client via
                    // unauthenticated `/v1/healthz` so the first create/exec
                    // never pays a cold handshake.
                    let health_url = format!("{base_url}/v1/healthz");
                    let _ = tokio::time::timeout(
                        WATCH_CONNECT_TIMEOUT,
                        prewarm_control_client.get(&health_url).send(),
                    )
                    .await;
                    run_worker_capacity_watcher(
                        idx,
                        node_name,
                        base_url,
                        auth_token,
                        watch_client,
                        scheduler,
                        shutdown_flag,
                    )
                    .await;
                }));
            }
        }

        Ok(Self {
            control_client,
            h2_tunnel_client,
            legacy_upgrade_client,
            shutdown,
            watcher_handles,
        })
    }

    pub(super) fn control_client(&self) -> &reqwest::Client {
        &self.control_client
    }

    pub(super) fn h2_tunnel_client(&self) -> &reqwest::Client {
        &self.h2_tunnel_client
    }

    pub(super) fn legacy_upgrade_client(&self) -> &reqwest::Client {
        &self.legacy_upgrade_client
    }
}

impl Drop for MetalWorkerPool {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for handle in self.watcher_handles.drain(..) {
            handle.abort();
        }
    }
}

async fn run_worker_capacity_watcher(
    idx: usize,
    node_name: String,
    base_url: String,
    auth_token: String,
    client: reqwest::Client,
    scheduler: Arc<MetalScheduler>,
    shutdown: Arc<AtomicBool>,
) {
    let watch_url = format!("{base_url}/v1/capacity/watch");
    let mut backoff = WATCH_INITIAL_BACKOFF;

    while !shutdown.load(Ordering::Acquire) {
        match run_watch_stream(idx, &watch_url, &auth_token, &client, &scheduler, &shutdown).await {
            WatchOutcome::EndedAfterData => {
                backoff = WATCH_INITIAL_BACKOFF;
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            WatchOutcome::Unsupported => {
                // Older worker (or HTTP/1.1 mock server) without `/v1/capacity/watch`:
                // stop watching cleanly and let `MetalScheduler`'s TTL-cached
                // `GET /v1/capacity` fallback handle capacity refreshes.
                tracing::debug!(
                    node = %node_name,
                    "metal worker does not expose /v1/capacity/watch; falling back to on-demand /v1/capacity"
                );
                return;
            }
            WatchOutcome::Error(err) => {
                tracing::debug!(
                    node = %node_name,
                    error = %err,
                    "metal worker capacity watch stream interrupted; reconnecting"
                );
            }
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
    }
}

enum WatchOutcome {
    EndedAfterData,
    Unsupported,
    Error(String),
}

async fn run_watch_stream(
    idx: usize,
    watch_url: &str,
    auth_token: &str,
    client: &reqwest::Client,
    scheduler: &MetalScheduler,
    shutdown: &AtomicBool,
) -> WatchOutcome {
    let resp = match tokio::time::timeout(
        WATCH_CONNECT_TIMEOUT,
        client.get(watch_url).bearer_auth(auth_token).send(),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => return WatchOutcome::Error(err.to_string()),
        Err(_) => return WatchOutcome::Error("connect timeout".to_owned()),
    };
    let status = resp.status();
    if matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
    ) {
        return WatchOutcome::Unsupported;
    }
    if status != StatusCode::OK {
        return WatchOutcome::Error(format!("unexpected status {status}"));
    }

    let mut stream = resp.bytes_stream();
    let mut buf = Vec::with_capacity(4096);
    let mut saw_frame = false;

    while !shutdown.load(Ordering::Acquire) {
        let Some(item) = stream.next().await else {
            break;
        };
        let chunk = match item {
            Ok(bytes) => bytes,
            Err(err) => return WatchOutcome::Error(err.to_string()),
        };
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_NDJSON_LINE_BYTES {
            return WatchOutcome::Error("capacity watch line exceeded maximum size".to_owned());
        }
        while let Some(newline_pos) = buf.iter().position(|&b| b == b'\n') {
            let line = buf[..newline_pos].to_vec();
            buf.drain(..=newline_pos);
            if line.is_empty() {
                continue;
            }
            match serde_json::from_slice::<NodeCapacity>(&line) {
                Ok(cap) => {
                    saw_frame = true;
                    scheduler.apply_pushed_capacity(idx, cap);
                }
                Err(err) => {
                    return WatchOutcome::Error(format!("decode capacity watch frame: {err}"));
                }
            }
        }
    }

    if saw_frame {
        WatchOutcome::EndedAfterData
    } else {
        WatchOutcome::Error("stream closed before first snapshot".to_owned())
    }
}

#[cfg(test)]
#[path = "worker_pool_tests.rs"]
mod tests;
