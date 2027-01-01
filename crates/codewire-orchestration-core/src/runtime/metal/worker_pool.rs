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

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use codewire_metal_types::types::NodeCapacity;
use futures_util::StreamExt as _;
use reqwest::StatusCode;
use tokio::task::JoinHandle;

use super::config::MetalDriverConfig;
use super::endpoints::{EndpointRegistry, EndpointSnapshot, run_endpoint_slice_watcher};
use super::scheduler::MetalScheduler;
use super::tls::{self, LoadedMetalTlsMaterial, MetalTlsConfig};

const WATCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WATCH_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(2);
const MAX_NDJSON_LINE_BYTES: usize = 512 * 1024;
/// Default interval for checking mounted mTLS client certificate, private key,
/// and CA bundle files for cert-manager rotations.
pub(super) const DEFAULT_TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(30);
/// Number of independent bulk HTTP/2 connections per worker for `cw cp`,
/// port-forwarding, daemon bulk streams, and SSH tunnels.
pub(super) const BULK_H2_LANE_COUNT: usize = 4;

/// Prometheus counter tracking `MetalWorkerPool` mTLS client-cert/CA reload
/// outcomes (`result="ok"|"error"`).
pub const METAL_WORKER_TLS_RELOADS_METRIC: &str = "codewire_metal_worker_tls_reloads_total";

static METAL_WORKER_TLS_RELOADS: OnceLock<prometheus::IntCounterVec> = OnceLock::new();

fn observe_metal_tls_reload(result: &'static str) {
    METAL_WORKER_TLS_RELOADS
        .get_or_init(|| {
            prometheus::register_int_counter_vec!(
                prometheus::Opts::new(
                    METAL_WORKER_TLS_RELOADS_METRIC,
                    "Total MetalWorkerPool mTLS client certificate and CA reload attempts.",
                ),
                &["result"]
            )
            .expect("metal worker TLS reload metric registration must be unique")
        })
        .with_label_values(&[result])
        .inc();
}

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

struct WorkerClientSet {
    /// Control-plane client with bounded `request_timeout`.
    control_client: reqwest::Client,
    /// Dedicated low-latency HTTP/2 streaming client (no whole-request body
    /// timeout) for `/v1/capacity/watch` and interactive `exec` tunnels.
    interactive_h2_client: reqwest::Client,
    /// Independent bulk HTTP/2 streaming clients (`BULK_H2_LANE_COUNT` lanes)
    /// so concurrent bulk transfers stripe across multiple TCP+mTLS H2
    /// connections without HoL-blocking interactive traffic.
    bulk_h2_clients: Vec<reqwest::Client>,
    /// Legacy HTTP/1.1-only client kept strictly for rolling-upgrade fallback
    /// to `GET /v1/vms/{id}/connect/{target}`.
    legacy_upgrade_client: reqwest::Client,
}

impl WorkerClientSet {
    fn build(
        request_timeout: Duration,
        all_plaintext: bool,
        tls_material: Option<&LoadedMetalTlsMaterial>,
    ) -> anyhow::Result<Self> {
        let control_client =
            tls::build_metal_http_client_from_material(request_timeout, tls_material)?;
        let interactive_h2_client = tls::build_metal_interactive_h2_http_client_from_material(
            request_timeout,
            all_plaintext,
            tls_material,
        )?;
        let mut bulk_h2_clients = Vec::with_capacity(BULK_H2_LANE_COUNT);
        for _ in 0..BULK_H2_LANE_COUNT {
            bulk_h2_clients.push(tls::build_metal_bulk_h2_http_client_from_material(
                request_timeout,
                all_plaintext,
                tls_material,
            )?);
        }
        let legacy_upgrade_client =
            tls::build_metal_tunnel_http_client_from_material(request_timeout, tls_material)?;

        Ok(Self {
            control_client,
            interactive_h2_client,
            bulk_h2_clients,
            legacy_upgrade_client,
        })
    }
}

/// Persistent multiplexed H2 worker pool and background capacity watcher
/// lifecycle guard owned by [`super::MetalDriver`].
pub(super) struct MetalWorkerPool {
    clients: Arc<RwLock<WorkerClientSet>>,
    bulk_lane_cursor: AtomicUsize,
    shutdown: Arc<AtomicBool>,
    watcher_handles: Vec<JoinHandle<()>>,
}

/// Controls how [`MetalWorkerPool`] drives `EndpointSlice` fleet discovery.
pub(super) enum DiscoveryWatchMode {
    /// Spawn the live Kubernetes `EndpointSlice` list+watch task using the
    /// supplied `kube::Client` (or `kube::Client::try_default()` if `None`).
    Kube(Option<kube::Client>),
    /// Do not spawn an ambient Kubernetes watcher; tests drive
    /// `MetalDriver::reconcile_endpoint_slices` directly.
    #[cfg(test)]
    Manual,
}

impl MetalWorkerPool {
    pub(super) fn new(
        config: &MetalDriverConfig,
        endpoints: Arc<EndpointRegistry>,
        scheduler: Arc<MetalScheduler>,
        watch_mode: DiscoveryWatchMode,
    ) -> anyhow::Result<Self> {
        Self::new_with_tls_reload_interval(
            config,
            endpoints,
            scheduler,
            watch_mode,
            DEFAULT_TLS_RELOAD_INTERVAL,
        )
    }

    pub(super) fn new_with_tls_reload_interval(
        config: &MetalDriverConfig,
        endpoints: Arc<EndpointRegistry>,
        scheduler: Arc<MetalScheduler>,
        watch_mode: DiscoveryWatchMode,
        tls_reload_interval: Duration,
    ) -> anyhow::Result<Self> {
        let discovery_plaintext = config.discovery.as_ref().is_none_or(|d| d.scheme == "http");
        let static_plaintext = config
            .endpoints
            .iter()
            .all(|ep| ep.base_url.starts_with("http://"));
        let all_plaintext = config.tls.is_none() && discovery_plaintext && static_plaintext;

        // Load mounted TLS/mTLS files once so all lanes share an atomic
        // snapshot of the same cert/key/CA generation.
        let initial_tls_material = config
            .tls
            .as_ref()
            .map(LoadedMetalTlsMaterial::load)
            .transpose()?;
        let initial_digest = initial_tls_material
            .as_ref()
            .map(LoadedMetalTlsMaterial::digest);

        let initial_clients = WorkerClientSet::build(
            config.request_timeout,
            all_plaintext,
            initial_tls_material.as_ref(),
        )?;
        let clients = Arc::new(RwLock::new(initial_clients));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut watcher_handles = Vec::new();

        // Pre-warm each worker's control and interactive H2 connections and
        // supervise dynamic per-node `/v1/capacity/watch` streams whenever
        // constructed inside a Tokio runtime.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if let (Some(tls_cfg), Some(digest)) = (config.tls.clone(), initial_digest) {
                let clients_for_reload = Arc::clone(&clients);
                let shutdown_for_reload = Arc::clone(&shutdown);
                let request_timeout = config.request_timeout;
                watcher_handles.push(handle.spawn(async move {
                    run_tls_reload_loop(
                        tls_cfg,
                        request_timeout,
                        all_plaintext,
                        digest,
                        tls_reload_interval,
                        clients_for_reload,
                        shutdown_for_reload,
                    )
                    .await;
                }));
            }

            if let (Some(discovery_cfg), DiscoveryWatchMode::Kube(kube_client)) =
                (config.discovery.clone(), watch_mode)
            {
                let registry_for_discovery = Arc::clone(&endpoints);
                let shutdown_for_discovery = Arc::clone(&shutdown);
                watcher_handles.push(handle.spawn(async move {
                    run_endpoint_slice_watcher(
                        discovery_cfg,
                        kube_client,
                        registry_for_discovery,
                        shutdown_for_discovery,
                    )
                    .await;
                }));
            }

            let supervisor_clients = Arc::clone(&clients);
            let supervisor_auth_token = config.auth_token.clone();
            let supervisor_scheduler = Arc::clone(&scheduler);
            let supervisor_shutdown = Arc::clone(&shutdown);
            let mut snapshot_rx = endpoints.subscribe();
            watcher_handles.push(handle.spawn(async move {
                run_fleet_watcher_supervisor(
                    &mut snapshot_rx,
                    supervisor_auth_token,
                    supervisor_clients,
                    supervisor_scheduler,
                    supervisor_shutdown,
                )
                .await;
            }));
        }

        Ok(Self {
            clients,
            bulk_lane_cursor: AtomicUsize::new(0),
            shutdown,
            watcher_handles,
        })
    }

    pub(super) fn control_client(&self) -> reqwest::Client {
        self.clients
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .control_client
            .clone()
    }

    pub(super) fn h2_tunnel_client(&self, traffic_class: TunnelTrafficClass) -> reqwest::Client {
        let guard = self.clients.read().unwrap_or_else(PoisonError::into_inner);
        match traffic_class {
            TunnelTrafficClass::Interactive => guard.interactive_h2_client.clone(),
            TunnelTrafficClass::Bulk => {
                let lane = self.bulk_lane_cursor.fetch_add(1, Ordering::Relaxed)
                    % guard.bulk_h2_clients.len();
                guard.bulk_h2_clients[lane].clone()
            }
        }
    }

    pub(super) fn legacy_upgrade_client(&self) -> reqwest::Client {
        self.clients
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .legacy_upgrade_client
            .clone()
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

async fn run_tls_reload_loop(
    tls_cfg: MetalTlsConfig,
    request_timeout: Duration,
    all_plaintext: bool,
    mut last_digest: [u8; 32],
    reload_interval: Duration,
    clients: Arc<RwLock<WorkerClientSet>>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Acquire) {
        tokio::time::sleep(reload_interval).await;
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let cfg = tls_cfg.clone();
        let clients_ref = Arc::clone(&clients);
        let prev_digest = last_digest;
        let outcome = tokio::task::spawn_blocking(move || {
            try_reload_tls_material(
                &cfg,
                request_timeout,
                all_plaintext,
                prev_digest,
                &clients_ref,
            )
        })
        .await;
        match outcome {
            Ok(Some(new_digest)) => {
                last_digest = new_digest;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "metal worker mTLS reload task failed; keeping last valid identity"
                );
                observe_metal_tls_reload("error");
            }
        }
    }
}

/// Checks mounted TLS/mTLS files for changes and atomically swaps the
/// `WorkerClientSet` when a valid rotated cert/key/CA is detected.
///
/// Returns `Some(new_digest)` on a successful swap, or `None` when the files
/// are unchanged or a transient read/parse/build error occurred (preserving the
/// last valid identity).
fn try_reload_tls_material(
    tls_cfg: &MetalTlsConfig,
    request_timeout: Duration,
    all_plaintext: bool,
    last_digest: [u8; 32],
    clients: &RwLock<WorkerClientSet>,
) -> Option<[u8; 32]> {
    let material = match LoadedMetalTlsMaterial::load(tls_cfg) {
        Ok(material) => material,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to read metal worker mTLS material; keeping last valid identity"
            );
            observe_metal_tls_reload("error");
            return None;
        }
    };
    let new_digest = material.digest();
    if new_digest == last_digest {
        return None;
    }

    let next_clients = match WorkerClientSet::build(request_timeout, all_plaintext, Some(&material))
    {
        Ok(next_clients) => next_clients,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to build metal worker HTTP clients from rotated mTLS material; keeping last valid identity"
            );
            observe_metal_tls_reload("error");
            return None;
        }
    };

    // Atomically publish the new client set without tearing down in-flight
    // requests or pre-warming every lane at once (zero connection storm).
    *clients.write().unwrap_or_else(PoisonError::into_inner) = next_clients;
    observe_metal_tls_reload("ok");
    tracing::info!(
        tls_digest = %digest_prefix_hex(&new_digest),
        "reloaded metal worker mTLS client pool from rotated TLS files"
    );
    Some(new_digest)
}

fn digest_prefix_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

struct ActiveNodeWatchers {
    tasks: HashMap<String, (u64, JoinHandle<()>)>,
}

impl Drop for ActiveNodeWatchers {
    fn drop(&mut self) {
        for (_, (_, handle)) in self.tasks.drain() {
            handle.abort();
        }
    }
}

async fn run_fleet_watcher_supervisor(
    snapshot_rx: &mut tokio::sync::watch::Receiver<Arc<EndpointSnapshot>>,
    auth_token: String,
    clients: Arc<RwLock<WorkerClientSet>>,
    scheduler: Arc<MetalScheduler>,
    shutdown: Arc<AtomicBool>,
) {
    let mut active = ActiveNodeWatchers {
        tasks: HashMap::new(),
    };

    loop {
        let snap = Arc::clone(&*snapshot_rx.borrow_and_update());
        scheduler.reconcile_nodes(&snap.by_node);

        // Stop capacity watchers for nodes removed from the fleet or whose
        // endpoint generation changed (e.g. Pod IP rotation).
        active.tasks.retain(
            |node_name, (generation, handle)| match snap.by_node.get(node_name) {
                Some(state) if state.generation == *generation => true,
                _ => {
                    handle.abort();
                    false
                }
            },
        );

        // Spawn capacity watchers for newly added or IP-rotated nodes.
        for (node_name, state) in &snap.by_node {
            if active.tasks.contains_key(node_name) {
                continue;
            }
            let watch_clients = Arc::clone(&clients);
            let prewarm_client = clients
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .control_client
                .clone();
            let base_url = state.endpoint.base_url.trim_end_matches('/').to_owned();
            let node_name_owned = node_name.clone();
            let auth_token = auth_token.clone();
            let scheduler = Arc::clone(&scheduler);
            let shutdown_flag = Arc::clone(&shutdown);
            let handle = tokio::spawn(async move {
                // Best-effort H2 TCP+mTLS pre-warm on the control client via
                // unauthenticated `/v1/healthz` so the first create/exec
                // never pays a cold handshake.
                let health_url = format!("{base_url}/v1/healthz");
                let _ = tokio::time::timeout(
                    WATCH_CONNECT_TIMEOUT,
                    prewarm_client.get(&health_url).send(),
                )
                .await;
                run_worker_capacity_watcher(
                    node_name_owned,
                    base_url,
                    auth_token,
                    watch_clients,
                    scheduler,
                    shutdown_flag,
                )
                .await;
            });
            active
                .tasks
                .insert(node_name.clone(), (state.generation, handle));
        }

        if shutdown.load(Ordering::Acquire) || snapshot_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn run_worker_capacity_watcher(
    node_name: String,
    base_url: String,
    auth_token: String,
    clients: Arc<RwLock<WorkerClientSet>>,
    scheduler: Arc<MetalScheduler>,
    shutdown: Arc<AtomicBool>,
) {
    let watch_url = format!("{base_url}/v1/capacity/watch");
    let mut backoff = WATCH_INITIAL_BACKOFF;

    while !shutdown.load(Ordering::Acquire) {
        let client = clients
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .interactive_h2_client
            .clone();
        match run_watch_stream(
            &node_name,
            &watch_url,
            &auth_token,
            &client,
            &scheduler,
            &shutdown,
        )
        .await
        {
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
    node_name: &str,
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
                    scheduler.apply_pushed_capacity(node_name, cap);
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
