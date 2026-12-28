//! Persistent multiplexed HTTP/2 worker connection pool and push-based
//! capacity watcher for [`super::MetalDriver`] (#8837, #9042).
//!
//! Each orchestration pod shards its persistent mTLS HTTP/2 connections per
//! `cw-metal-worker` node by traffic class:
//! - 1 dedicated low-latency control/interactive lane (control RPCs, capacity
//!   watch stream, and interactive `exec` tunnels) so interactive terminals
//!   never suffer head-of-line blocking behind bulk transfers.
//! - 4 sharded bulk H2 lanes (`cw cp`, daemon file/port-forward streams, and
//!   SSH tunnels) distributed round-robin across independent TCP+mTLS H2
//!   connections.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
/// Number of independent bulk HTTP/2 connections per worker for `cw cp`,
/// port-forwarding, daemon bulk streams, and SSH tunnels.
pub(super) const BULK_H2_LANE_COUNT: usize = 4;

/// Traffic class used to route multiplexed H2 tunnels onto isolated HTTP/2
/// connections per worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TunnelTrafficClass {
    /// Low-latency lane shared with capacity watch for interactive exec/terminal.
    Interactive,
    /// Sharded bulk lanes for `cw cp`, daemon bulk streams, port-forward, and SSH.
    Bulk,
}

impl TunnelTrafficClass {
    pub(super) fn for_target(target: &str) -> Self {
        match target {
            "exec" => Self::Interactive,
            _ => Self::Bulk,
        }
    }
}

/// Persistent multiplexed H2 worker pool and background capacity watcher
/// lifecycle guard owned by [`super::MetalDriver`].
pub(super) struct MetalWorkerPool {
    /// Control-plane client with bounded `request_timeout`.
    control_client: reqwest::Client,
    /// Dedicated low-latency HTTP/2 streaming client (no whole-request body
    /// timeout) for `/v1/capacity/watch` and interactive `exec` tunnels.
    interactive_h2_client: reqwest::Client,
    /// Independent bulk HTTP/2 streaming clients (`BULK_H2_LANE_COUNT` lanes)
    /// so concurrent bulk transfers stripe across multiple TCP+mTLS H2
    /// connections without HoL-blocking interactive traffic.
    bulk_h2_clients: Vec<reqwest::Client>,
    bulk_lane_cursor: AtomicUsize,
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

        // Control RPCs carry a bounded `config.request_timeout`, while the
        // dedicated interactive H2 lane and sharded bulk H2 lanes use no
        // whole-request body timeout.
        let control_client =
            tls::build_metal_http_client(config.request_timeout, config.tls.as_ref())?;
        let interactive_h2_client = tls::build_metal_interactive_h2_http_client(
            config.request_timeout,
            all_plaintext,
            config.tls.as_ref(),
        )?;
        let mut bulk_h2_clients = Vec::with_capacity(BULK_H2_LANE_COUNT);
        for _ in 0..BULK_H2_LANE_COUNT {
            bulk_h2_clients.push(tls::build_metal_bulk_h2_http_client(
                config.request_timeout,
                all_plaintext,
                config.tls.as_ref(),
            )?);
        }

        let legacy_upgrade_client =
            tls::build_metal_tunnel_http_client(config.request_timeout, config.tls.as_ref())?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut watcher_handles = Vec::new();

        // Pre-warm each worker's control and interactive H2 connections and
        // subscribe to push-based capacity heartbeats whenever constructed
        // inside a Tokio runtime.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            for (idx, ep) in config.endpoints.iter().enumerate() {
                let watch_client = interactive_h2_client.clone();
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
            interactive_h2_client,
            bulk_h2_clients,
            bulk_lane_cursor: AtomicUsize::new(0),
            legacy_upgrade_client,
            shutdown,
            watcher_handles,
        })
    }

    pub(super) fn control_client(&self) -> &reqwest::Client {
        &self.control_client
    }

    pub(super) fn h2_tunnel_client(&self, traffic_class: TunnelTrafficClass) -> &reqwest::Client {
        match traffic_class {
            TunnelTrafficClass::Interactive => &self.interactive_h2_client,
            TunnelTrafficClass::Bulk => {
                let lane = self.bulk_lane_cursor.fetch_add(1, Ordering::Relaxed)
                    % self.bulk_h2_clients.len();
                &self.bulk_h2_clients[lane]
            }
        }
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
