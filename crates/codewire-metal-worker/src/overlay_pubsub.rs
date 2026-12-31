//! O(1) fleet overlay route distribution over Valkey RESP2 pub/sub with
//! authoritative hash state and full-state resync on reconnect (#9048).
//!
//! Control-plane replicas atomically persist the latest signed
//! [`SyncOverlayRouteRequest`] in the Valkey hash `cw:metal:overlay:state`
//! (guarded per `vm_id` against epoch regression and delayed `HDEL`
//! resurrection via Lua `EVAL`) and publish an Ed25519-signed
//! [`OverlayRouteBroadcast`] message on `cw:metal:overlay:routes:v1`. Each
//! worker runs a background subscriber that, immediately after every
//! `SUBSCRIBE` ack, runs `HGETALL cw:metal:overlay:state` on a pooled control
//! connection and reconciles local routes in a single blocking pass without
//! rejecting live VMs whose initial certificate TTL has elapsed or poisoning
//! epoch watermarks. If Valkey is unreachable, the subscriber falls back to
//! pulling signed routes from the orchestration `GET /v1/overlay/routes`
//! endpoint when configured.

use std::sync::Arc;
use std::time::Duration;

pub use codewire_metal_types::overlay_pubsub::{
    CW_METAL_OVERLAY_FALLBACK_TOKEN_ENV, CW_METAL_OVERLAY_FALLBACK_URL_ENV,
    CW_METAL_OVERLAY_VALKEY_PASSWORD_ENV, CW_METAL_OVERLAY_VALKEY_URL_ENV, OVERLAY_PUBSUB_CHANNEL,
    OVERLAY_REMOVE_TOMBSTONE_TTL_SECS, OVERLAY_STATE_HASH_KEY, OverlayPubSubEndpoint,
    OverlayPubSubPublisher, OverlayRouteBroadcast, OverlayRoutesSnapshotResponse,
    REMOVE_STATE_AND_PUBLISH_LUA, UPSERT_STATE_AND_PUBLISH_LUA, overlay_remove_tombstone_key,
    overlay_state_field,
};
#[cfg(test)]
use codewire_metal_types::overlay_pubsub::{FALLBACK_VALKEY_PASSWORD_ENV, FALLBACK_VALKEY_URL_ENV};
use codewire_metal_types::overlay_pubsub::{
    PUBSUB_IO_TIMEOUT, RespValue, ValkeyConnPool, connect_valkey, encode_resp_array,
    read_resp_value,
};
use tokio::io::AsyncWriteExt as _;
#[cfg(test)]
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::manager::MetalVmManager;
use crate::migration::SyncOverlayRouteRequest;
use crate::uffd_peer::PeerTlsConfig;

const RESYNC_IO_TIMEOUT: Duration = Duration::from_secs(2);
const SUBSCRIBER_RESYNC_POOL_SIZE: usize = 2;
const SUBSCRIBER_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const SUBSCRIBER_MAX_BACKOFF: Duration = Duration::from_secs(2);
/// Idle interval before sending a RESP2 `PING` probe on the `SUBSCRIBE` socket
/// so half-open / silent TCP drops are detected quickly instead of waiting for
/// the OS TCP keepalive timer.
const SUBSCRIBER_PING_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum wait for a `PONG` (or any valid RESP frame) after sending `PING`
/// before treating the `SUBSCRIBE` socket as dead and reconnecting.
const SUBSCRIBER_PONG_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum elements accepted from `HGETALL cw:metal:overlay:state` (32,768 routes).
const MAX_HGETALL_ARRAY_LEN: usize = 65_536;
/// Orchestration HTTP `GET /v1/overlay/routes` pull fallback used when Valkey
/// is unreachable during startup or reconnect resync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayPullFallback {
    pub base_url: String,
    pub bearer_token: Option<String>,
    pub tls: Option<PeerTlsConfig>,
}

impl OverlayPullFallback {
    /// Parse an HTTP/HTTPS orchestration base URL and optional bearer token.
    pub fn parse(raw_url: &str, bearer_token: Option<&str>) -> Result<Self, String> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let after_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .ok_or_else(|| {
                "overlay pull fallback URL must use http:// or https:// scheme".to_owned()
            })?;
        let authority = after_scheme.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.starts_with(':') {
            return Err("overlay pull fallback URL must include a non-empty host".to_owned());
        }
        let token = bearer_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Ok(Self {
            base_url: trimmed.to_owned(),
            bearer_token: token,
            tls: None,
        })
    }

    /// Attach optional mTLS client/CA configuration for `https://` fallback pulls.
    pub fn with_tls(mut self, tls: Option<PeerTlsConfig>) -> Self {
        self.tls = tls;
        self
    }

    /// Resolve the optional orchestration pull fallback from process env vars.
    pub fn from_env() -> Option<Self> {
        Self::parse_from_env(|k| std::env::var(k).ok())
    }

    pub fn parse_from_env<F>(get: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_url = get(CW_METAL_OVERLAY_FALLBACK_URL_ENV).filter(|s| !s.trim().is_empty())?;
        let token = get(CW_METAL_OVERLAY_FALLBACK_TOKEN_ENV).filter(|s| !s.trim().is_empty());
        match Self::parse(&raw_url, token.as_deref()) {
            Ok(cfg) => Some(cfg),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "invalid orchestration overlay pull fallback URL; ignoring"
                );
                None
            }
        }
    }

    fn routes_url(&self) -> String {
        if self.base_url.ends_with("/v1/overlay/routes") {
            self.base_url.clone()
        } else {
            format!("{}/v1/overlay/routes", self.base_url)
        }
    }

    /// Build a `reqwest::Client` configured with mTLS CA + client identity when
    /// pulling over `https://` with [`PeerTlsConfig`], or a standard timeout-bounded
    /// client otherwise.
    pub fn build_http_client(&self) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(RESYNC_IO_TIMEOUT)
            .timeout(RESYNC_IO_TIMEOUT);
        if self.base_url.starts_with("https://")
            && let Some(tls) = self.tls.as_ref()
        {
            let ca_pem = std::fs::read(&tls.ca_cert_path)
                .map_err(|err| format!("read fallback TLS CA {:?}: {err}", tls.ca_cert_path))?;
            let ca_certs = reqwest::Certificate::from_pem_bundle(&ca_pem)
                .map_err(|err| format!("parse fallback TLS CA {:?}: {err}", tls.ca_cert_path))?;
            if ca_certs.is_empty() {
                return Err(format!(
                    "fallback TLS CA bundle {:?} contains no certificates",
                    tls.ca_cert_path
                ));
            }
            let mut combined = std::fs::read(&tls.client_cert_path).map_err(|err| {
                format!(
                    "read fallback TLS client cert {:?}: {err}",
                    tls.client_cert_path
                )
            })?;
            if !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            let key_pem = std::fs::read(&tls.client_key_path).map_err(|err| {
                format!(
                    "read fallback TLS client key {:?}: {err}",
                    tls.client_key_path
                )
            })?;
            combined.extend_from_slice(&key_pem);
            let identity = reqwest::Identity::from_pem(&combined).map_err(|err| {
                format!(
                    "parse fallback TLS identity {:?}: {err}",
                    tls.client_cert_path
                )
            })?;
            builder = builder.tls_built_in_root_certs(false).identity(identity);
            for cert in ca_certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        builder
            .build()
            .map_err(|err| format!("build overlay pull fallback HTTP client: {err}"))
    }
}

pub(crate) struct SubscriberOptions {
    pub channel: String,
    pub state_key: String,
    pub fallback: Option<OverlayPullFallback>,
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
}

impl Default for SubscriberOptions {
    fn default() -> Self {
        Self {
            channel: OVERLAY_PUBSUB_CHANNEL.to_owned(),
            state_key: OVERLAY_STATE_HASH_KEY.to_owned(),
            fallback: None,
            ping_interval: SUBSCRIBER_PING_INTERVAL,
            pong_timeout: SUBSCRIBER_PONG_TIMEOUT,
        }
    }
}

/// Spawn a background Valkey pub/sub subscriber that applies signed
/// [`OverlayRouteBroadcast`] messages and performs full-state resync on every
/// connect/reconnect.
pub fn spawn_overlay_pubsub_subscriber(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_fallback(endpoint, manager, None, shutdown)
}

/// Spawn a background Valkey pub/sub subscriber with an optional orchestration
/// `GET /v1/overlay/routes` pull fallback when Valkey is unreachable.
pub fn spawn_overlay_pubsub_subscriber_with_fallback(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    fallback: Option<OverlayPullFallback>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            fallback,
            ..SubscriberOptions::default()
        },
    )
}

pub fn spawn_overlay_pubsub_subscriber_on_channel(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            channel,
            ..SubscriberOptions::default()
        },
    )
}

#[cfg(test)]
pub(crate) fn spawn_overlay_pubsub_subscriber_with_keepalive(
    endpoint: OverlayPubSubEndpoint,
    channel: String,
    manager: Arc<MetalVmManager>,
    shutdown: watch::Receiver<bool>,
    ping_interval: Duration,
    pong_timeout: Duration,
) -> JoinHandle<()> {
    spawn_overlay_pubsub_subscriber_with_options(
        endpoint,
        manager,
        shutdown,
        SubscriberOptions {
            channel,
            ping_interval,
            pong_timeout,
            ..SubscriberOptions::default()
        },
    )
}

pub(crate) fn spawn_overlay_pubsub_subscriber_with_options(
    endpoint: OverlayPubSubEndpoint,
    manager: Arc<MetalVmManager>,
    mut shutdown: watch::Receiver<bool>,
    opts: SubscriberOptions,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let control_pool = ValkeyConnPool::new(endpoint.clone(), SUBSCRIBER_RESYNC_POOL_SIZE);
        let http_client = opts
            .fallback
            .as_ref()
            .and_then(|fb| match fb.build_http_client() {
                Ok(client) => Some(client),
                Err(err) => {
                    tracing::warn!(
                        fallback_url = %fb.base_url,
                        error = %err,
                        "failed to configure orchestration overlay pull fallback HTTP/TLS client"
                    );
                    None
                }
            });
        let mut backoff = SUBSCRIBER_INITIAL_BACKOFF;
        while !*shutdown.borrow() {
            let mut subscribed = false;
            match run_subscriber_session(
                &endpoint,
                &control_pool,
                &opts,
                http_client.as_ref(),
                &manager,
                &mut shutdown,
                &mut subscribed,
            )
            .await
            {
                Ok(()) => break,
                Err(err) => {
                    if *shutdown.borrow() {
                        break;
                    }
                    if subscribed {
                        backoff = SUBSCRIBER_INITIAL_BACKOFF;
                    }
                    tracing::debug!(
                        channel = %opts.channel,
                        error = %err,
                        "metal worker overlay Valkey pub/sub disconnected; reconnecting"
                    );
                    if let (Some(fallback), Some(client)) =
                        (opts.fallback.as_ref(), http_client.as_ref())
                        && let Err(pull_err) = pull_overlay_routes_from_orchestration(
                            fallback,
                            client,
                            Arc::clone(&manager),
                        )
                        .await
                    {
                        tracing::debug!(
                            error = %pull_err,
                            "orchestration overlay pull fallback failed while Valkey unreachable"
                        );
                    }
                }
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(SUBSCRIBER_MAX_BACKOFF);
        }
    })
}

async fn run_subscriber_session(
    endpoint: &OverlayPubSubEndpoint,
    control_pool: &ValkeyConnPool,
    opts: &SubscriberOptions,
    http_client: Option<&reqwest::Client>,
    manager: &Arc<MetalVmManager>,
    shutdown: &mut watch::Receiver<bool>,
    subscribed: &mut bool,
) -> Result<(), String> {
    let mut conn = connect_valkey(endpoint).await?;
    let sub_cmd = encode_resp_array(&["SUBSCRIBE", &opts.channel]);
    tokio::time::timeout(PUBSUB_IO_TIMEOUT, conn.writer.write_all(&sub_cmd))
        .await
        .map_err(|_| "valkey SUBSCRIBE write timeout".to_owned())?
        .map_err(|e| format!("valkey SUBSCRIBE write: {e}"))?;

    // Wait for the initial SUBSCRIBE acknowledgement with a bounded timeout so
    // a blackholed socket fails promptly.
    let ack = tokio::select! {
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                return Ok(());
            }
            return Err("valkey SUBSCRIBE interrupted".to_owned());
        }
        res = tokio::time::timeout(PUBSUB_IO_TIMEOUT, read_resp_value(&mut conn.reader)) => {
            res.map_err(|_| "valkey SUBSCRIBE ack timeout".to_owned())??
        }
    };
    handle_subscriber_frame(&opts.channel, manager, ack);

    // Immediately after SUBSCRIBE ack (so any subsequent PUBLISH is buffered on
    // the SUBSCRIBE socket), run HGETALL on a pooled control connection to
    // converge local overlay state. Reset reconnect backoff (`*subscribed = true`)
    // only after resync succeeds so persistent HGETALL failures still back off.
    if let Err(err) = resync_from_valkey(control_pool, &opts.state_key, manager).await {
        tracing::warn!(
            state_key = %opts.state_key,
            error = %err,
            "Valkey overlay HGETALL resync failed after SUBSCRIBE ack"
        );
        if let (Some(fallback), Some(client)) = (opts.fallback.as_ref(), http_client) {
            pull_overlay_routes_from_orchestration(fallback, client, Arc::clone(manager)).await?;
        } else {
            return Err(err);
        }
    }
    *subscribed = true;

    let ping_cmd = encode_resp_array(&["PING"]);
    let mut awaiting_pong = false;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let wait_timeout = if awaiting_pong {
            opts.pong_timeout
        } else {
            opts.ping_interval
        };
        let read_outcome = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = tokio::time::timeout(wait_timeout, read_resp_value(&mut conn.reader)) => res,
        };
        match read_outcome {
            Ok(Ok(frame)) => {
                awaiting_pong = false;
                handle_subscriber_frame(&opts.channel, manager, frame);
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                if awaiting_pong {
                    return Err("valkey SUBSCRIBE keepalive PONG timeout".to_owned());
                }
                tokio::time::timeout(PUBSUB_IO_TIMEOUT, conn.writer.write_all(&ping_cmd))
                    .await
                    .map_err(|_| "valkey SUBSCRIBE PING write timeout".to_owned())?
                    .map_err(|e| format!("valkey SUBSCRIBE PING write: {e}"))?;
                awaiting_pong = true;
            }
        }
    }
}

async fn resync_from_valkey(
    control_pool: &ValkeyConnPool,
    state_key: &str,
    manager: &Arc<MetalVmManager>,
) -> Result<(), String> {
    let cmd = encode_resp_array(&["HGETALL", state_key]);
    let reply = control_pool
        .round_trip(&cmd, RESYNC_IO_TIMEOUT, MAX_HGETALL_ARRAY_LEN)
        .await?;
    let RespValue::Array(items) = reply else {
        return Err(format!("unexpected HGETALL reply: {reply:?}"));
    };
    let (pairs, remainder) = items.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!(
            "malformed HGETALL reply with odd length {}",
            items.len()
        ));
    }

    let mut routes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let (RespValue::Bulk(Some(field)), RespValue::Bulk(Some(raw_json))) = (&pair[0], &pair[1])
        else {
            tracing::warn!("ignoring non-bulk entry in Valkey overlay state hash");
            continue;
        };
        let req: SyncOverlayRouteRequest = match serde_json::from_str(raw_json) {
            Ok(req) => req,
            Err(err) => {
                tracing::warn!(
                    field = %field,
                    error = %err,
                    "ignoring malformed overlay route entry in Valkey state hash"
                );
                continue;
            }
        };
        let expected_field =
            overlay_state_field(req.certificate.tenant_vni, req.certificate.virtual_ip);
        if *field != expected_field {
            tracing::warn!(
                field = %field,
                expected_field = %expected_field,
                vm_id = %req.certificate.vm_id,
                "ignoring Valkey overlay state hash entry with mismatched key"
            );
            continue;
        }
        routes.push(req);
    }

    apply_full_state_snapshot(Arc::clone(manager), routes).await;
    Ok(())
}

/// Pull the authoritative signed overlay route snapshot from orchestration
/// `GET /v1/overlay/routes` and converge local overlay state.
pub async fn pull_overlay_routes_from_orchestration(
    fallback: &OverlayPullFallback,
    client: &reqwest::Client,
    manager: Arc<MetalVmManager>,
) -> Result<(), String> {
    let url = fallback.routes_url();
    let mut req = client.get(&url);
    if let Some(token) = fallback.bearer_token.as_deref() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|err| format!("GET {url} failed: {err}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url} returned HTTP {}", resp.status()));
    }
    let snapshot: OverlayRoutesSnapshotResponse = resp
        .json()
        .await
        .map_err(|err| format!("decode GET {url} overlay snapshot: {err}"))?;
    apply_full_state_snapshot(manager, snapshot.routes).await;
    Ok(())
}

async fn apply_full_state_snapshot(
    manager: Arc<MetalVmManager>,
    routes: Vec<SyncOverlayRouteRequest>,
) {
    // Offload single-pass Ed25519 verification + route reconciliation off
    // Tokio async worker threads so large fleet resyncs never starve I/O.
    match tokio::task::spawn_blocking(move || manager.reconcile_overlay_snapshot(routes)).await {
        Ok(report) => {
            if report.pruned > 0 || report.invalid > 0 {
                tracing::debug!(
                    authoritative = report.authoritative,
                    upserted = report.upserted,
                    pruned = report.pruned,
                    invalid = report.invalid,
                    "reconciled local overlay routes after full-state resync"
                );
            }
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "overlay full-state resync blocking task failed"
            );
        }
    }
}

fn handle_subscriber_frame(channel: &str, manager: &MetalVmManager, frame: RespValue) {
    if let RespValue::Array(items) = frame
        && items.len() == 3
        && let (
            RespValue::Bulk(Some(kind)),
            RespValue::Bulk(Some(msg_channel)),
            RespValue::Bulk(Some(payload)),
        ) = (&items[0], &items[1], &items[2])
        && kind == "message"
        && msg_channel == channel
    {
        apply_overlay_broadcast(manager, payload);
    }
}

fn apply_overlay_broadcast(manager: &MetalVmManager, payload: &str) {
    let msg: OverlayRouteBroadcast = match serde_json::from_str(payload) {
        Ok(msg) => msg,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "ignoring malformed overlay pub/sub broadcast payload"
            );
            return;
        }
    };
    match msg {
        OverlayRouteBroadcast::Upsert(req) => {
            let vm_id = req.certificate.vm_id.clone();
            let epoch = req.certificate.epoch;
            if let Err(err) = manager.sync_overlay_route(req) {
                tracing::debug!(
                    vm_id = %vm_id,
                    epoch,
                    error = %err,
                    "overlay pub/sub route upsert rejected or superseded"
                );
            }
        }
        OverlayRouteBroadcast::Remove(req) => {
            let vm_id = req.certificate.vm_id.clone();
            let epoch = req.certificate.epoch;
            if let Err(err) = manager.remove_overlay_route(req) {
                tracing::debug!(
                    vm_id = %vm_id,
                    epoch,
                    error = %err,
                    "overlay pub/sub route removal rejected or superseded"
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "overlay_pubsub_tests.rs"]
mod tests;
