//! Lock-free dynamic fleet endpoint registry and single-namespace Kubernetes
//! `EndpointSlice` watcher for [`super::MetalDriver`] (#9048).
//!
//! Replaces static `Vec<MetalWorkerEndpoint>` + `usize` indexing with an
//! atomically swapped `Arc<EndpointSnapshot>` keyed by `node_name`. When
//! `CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE` is unset, the registry holds the
//! static `CW_METAL_WORKER_ENDPOINTS` list unchanged for zero-downtime rollover.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use futures_util::TryStreamExt as _;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Api;
use kube::api::{ListParams, WatchEvent, WatchParams};
use tokio::sync::watch;

use super::MetalDriver;
use super::config::{
    CW_METAL_ALLOW_INSECURE_HTTP_ENV, CW_METAL_REQUIRE_TLS_ENV, MetalDriverConfig,
    MetalWorkerEndpoint,
};

/// Kubernetes Service name whose `EndpointSlice` objects provide dynamic
/// `cw-metal-worker` fleet membership (`kubernetes.io/service-name=<service>`).
/// Unset or blank disables dynamic discovery and uses `CW_METAL_WORKER_ENDPOINTS`.
pub const CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV: &str =
    "CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE";

/// Mandatory single Kubernetes namespace to watch for `EndpointSlice` objects
/// when `CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE` is configured. Every watched
/// slice is verified against this exact namespace (fail-closed, zero
/// cross-namespace injection).
pub const CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV: &str =
    "CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE";

/// Optional EndpointSlice TCP port name to match (defaults to `"control"` when
/// `CW_METAL_DISCOVERY_PORT` is unset).
pub const CW_METAL_DISCOVERY_PORT_NAME_ENV: &str = "CW_METAL_DISCOVERY_PORT_NAME";

/// Optional explicit TCP port number (`1..=65535`) for discovered worker
/// endpoints.
pub const CW_METAL_DISCOVERY_PORT_ENV: &str = "CW_METAL_DISCOVERY_PORT";

/// Optional URL scheme for discovered worker endpoints (`"https"` by default;
/// `"http"` requires explicit dev-only `CW_METAL_ALLOW_INSECURE_HTTP=true` and
/// no TLS/mTLS configuration).
pub const CW_METAL_DISCOVERY_SCHEME_ENV: &str = "CW_METAL_DISCOVERY_SCHEME";

const DEFAULT_DISCOVERY_PORT_NAME: &str = "control";
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";
const WATCH_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(5);
const WATCH_TIMEOUT_SECS: u32 = 290;

/// Single-namespace Kubernetes `EndpointSlice` discovery configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalEndpointSliceDiscoveryConfig {
    pub namespace: String,
    pub service_name: String,
    pub port_name: Option<String>,
    pub explicit_port: Option<u16>,
    pub scheme: String,
}

impl MetalEndpointSliceDiscoveryConfig {
    /// Parse and validate EndpointSlice discovery configuration from env vars.
    ///
    /// Returns `Ok(None)` when `CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE` is
    /// unset or blank. Fails closed on missing/invalid namespace, invalid
    /// service name, invalid port, or forbidden plaintext `http` scheme.
    pub fn from_env_lookup<F>(
        get: &F,
        require_tls: bool,
        tls_configured: bool,
        allow_insecure_http: bool,
    ) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let service_name = match get(CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV) {
            Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
            _ => return Ok(None),
        };
        anyhow::ensure!(
            is_valid_k8s_dns_label(&service_name),
            "{CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV}: invalid Kubernetes Service name {service_name:?}"
        );

        let namespace = get(CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "{CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV} must be set when {CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV} is configured"
                )
            })?;
        anyhow::ensure!(
            is_valid_k8s_dns_label(&namespace),
            "{CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV}: invalid Kubernetes namespace {namespace:?}"
        );

        let explicit_port = match get(CW_METAL_DISCOVERY_PORT_ENV) {
            Some(raw) if !raw.trim().is_empty() => {
                let port: u16 = raw.trim().parse().with_context(|| {
                    format!("{CW_METAL_DISCOVERY_PORT_ENV} must be a valid TCP port (1..=65535)")
                })?;
                anyhow::ensure!(
                    port > 0,
                    "{CW_METAL_DISCOVERY_PORT_ENV} must be greater than zero"
                );
                Some(port)
            }
            _ => None,
        };

        let explicit_port_name = get(CW_METAL_DISCOVERY_PORT_NAME_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let port_name = match explicit_port_name {
            Some(name) => {
                anyhow::ensure!(
                    is_valid_k8s_dns_label(&name),
                    "{CW_METAL_DISCOVERY_PORT_NAME_ENV}: invalid EndpointSlice port name {name:?}"
                );
                Some(name)
            }
            None if explicit_port.is_none() => Some(DEFAULT_DISCOVERY_PORT_NAME.to_owned()),
            None => None,
        };

        let scheme = match get(CW_METAL_DISCOVERY_SCHEME_ENV) {
            Some(raw) if !raw.trim().is_empty() => raw.trim().to_ascii_lowercase(),
            _ => "https".to_owned(),
        };
        anyhow::ensure!(
            matches!(scheme.as_str(), "https" | "http"),
            "{CW_METAL_DISCOVERY_SCHEME_ENV}: scheme {scheme:?} must be \"https\" or \"http\""
        );
        if scheme == "http" {
            if require_tls || tls_configured {
                bail!(
                    "{CW_METAL_DISCOVERY_SCHEME_ENV}=http is forbidden when {CW_METAL_REQUIRE_TLS_ENV}=true or TLS/mTLS is configured"
                );
            }
            anyhow::ensure!(
                allow_insecure_http,
                "{CW_METAL_DISCOVERY_SCHEME_ENV}=http is forbidden unless dev-only {CW_METAL_ALLOW_INSECURE_HTTP_ENV}=true is explicitly set"
            );
        }

        Ok(Some(Self {
            namespace,
            service_name,
            port_name,
            explicit_port,
            scheme,
        }))
    }

    pub fn label_selector(&self) -> String {
        format!("{SERVICE_NAME_LABEL}={}", self.service_name)
    }
}

/// Immutable state for one active `cw-metal-worker` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerEndpointState {
    pub endpoint: MetalWorkerEndpoint,
    /// Monotonic generation bumped when this node is added or its `base_url`
    /// changes (e.g. Pod IP rotation after a DaemonSet restart).
    pub generation: u64,
}

/// Immutable fleet membership snapshot served lock-free via `Arc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointSnapshot {
    pub by_node: HashMap<String, WorkerEndpointState>,
    /// Sorted node names giving deterministic rotation tie-breaking without
    /// relying on `HashMap` iteration order or fixed `Vec` indices.
    pub sorted_nodes: Vec<String>,
}

impl EndpointSnapshot {
    pub fn get(&self, node_name: &str) -> Option<&MetalWorkerEndpoint> {
        self.by_node.get(node_name).map(|s| &s.endpoint)
    }

    pub fn contains(&self, node_name: &str) -> bool {
        self.by_node.contains_key(node_name)
    }

    pub fn len(&self) -> usize {
        self.sorted_nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sorted_nodes.is_empty()
    }

    pub fn endpoints(&self) -> Vec<MetalWorkerEndpoint> {
        self.sorted_nodes
            .iter()
            .filter_map(|node| self.by_node.get(node).map(|s| s.endpoint.clone()))
            .collect()
    }
}

/// Membership changes observed during an atomic [`EndpointRegistry::apply_fleet`] swap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetDelta {
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
}

impl FleetDelta {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.updated.is_empty() && self.removed.is_empty()
    }
}

/// Lock-free dynamic registry of active `cw-metal-worker` endpoints keyed by
/// `node_name`, backed by an atomically swapped `Arc<EndpointSnapshot>`.
pub struct EndpointRegistry {
    snapshot_tx: watch::Sender<Arc<EndpointSnapshot>>,
    next_generation: AtomicU64,
    tls_required: bool,
}

impl EndpointRegistry {
    /// Construct a registry seeded with initial endpoints (static list or empty
    /// when waiting for initial `EndpointSlice` discovery).
    pub fn new(
        initial_endpoints: Vec<MetalWorkerEndpoint>,
        tls_required: bool,
    ) -> anyhow::Result<Self> {
        let initial_snapshot = build_snapshot(
            &EndpointSnapshot::default(),
            initial_endpoints,
            tls_required,
            &AtomicU64::new(1),
        )?
        .0;
        let next_gen = initial_snapshot
            .by_node
            .values()
            .map(|s| s.generation)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let (snapshot_tx, _rx) = watch::channel(Arc::new(initial_snapshot));
        Ok(Self {
            snapshot_tx,
            next_generation: AtomicU64::new(next_gen),
            tls_required,
        })
    }

    /// Return the current immutable fleet snapshot with zero cross-await lock contention.
    pub fn snapshot(&self) -> Arc<EndpointSnapshot> {
        Arc::clone(&*self.snapshot_tx.borrow())
    }

    /// Subscribe to atomic fleet membership updates.
    pub fn subscribe(&self) -> watch::Receiver<Arc<EndpointSnapshot>> {
        self.snapshot_tx.subscribe()
    }

    pub fn get(&self, node_name: &str) -> Option<MetalWorkerEndpoint> {
        let trimmed = node_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.snapshot().get(trimmed).cloned()
    }

    pub fn contains(&self, node_name: &str) -> bool {
        let trimmed = node_name.trim();
        !trimmed.is_empty() && self.snapshot().contains(trimmed)
    }

    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshot().is_empty()
    }

    pub fn all_endpoints(&self) -> Vec<MetalWorkerEndpoint> {
        self.snapshot().endpoints()
    }

    /// Atomically replace the active fleet snapshot after validating every
    /// endpoint fail-closed (URL scheme, TLS requirement, unique node names).
    pub fn apply_fleet(&self, endpoints: Vec<MetalWorkerEndpoint>) -> anyhow::Result<FleetDelta> {
        let prev = self.snapshot();
        let (next, delta) =
            build_snapshot(&prev, endpoints, self.tls_required, &self.next_generation)?;
        if !delta.is_empty() {
            self.snapshot_tx.send_replace(Arc::new(next));
        }
        Ok(delta)
    }
}

fn build_snapshot(
    prev: &EndpointSnapshot,
    endpoints: Vec<MetalWorkerEndpoint>,
    tls_required: bool,
    next_generation: &AtomicU64,
) -> anyhow::Result<(EndpointSnapshot, FleetDelta)> {
    let mut by_node = HashMap::with_capacity(endpoints.len());
    let mut seen = HashSet::with_capacity(endpoints.len());
    let mut delta = FleetDelta::default();

    for ep in endpoints {
        let node_name = ep.node_name.trim().to_owned();
        anyhow::ensure!(
            !node_name.is_empty()
                && !node_name
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/'),
            "metal worker endpoint has invalid node_name {:?}",
            ep.node_name
        );
        anyhow::ensure!(
            seen.insert(node_name.clone()),
            "duplicate metal worker endpoint for node {node_name:?}"
        );
        let base_url = ep.base_url.trim().trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&base_url)
            .with_context(|| format!("invalid metal worker endpoint URL {base_url:?}"))?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
            "metal worker endpoint URL {base_url:?} must be a valid http(s) URL with host"
        );
        anyhow::ensure!(
            parsed.username().is_empty() && parsed.password().is_none(),
            "metal worker endpoint URL must not embed credentials"
        );
        if tls_required {
            anyhow::ensure!(
                parsed.scheme() == "https",
                "plaintext http:// endpoint {base_url:?} is forbidden when TLS/mTLS is configured"
            );
        }

        let normalized = MetalWorkerEndpoint {
            node_name: node_name.clone(),
            base_url,
        };
        let generation = match prev.by_node.get(&node_name) {
            Some(existing) if existing.endpoint.base_url == normalized.base_url => {
                existing.generation
            }
            Some(_) => {
                delta.updated.push(node_name.clone());
                next_generation.fetch_add(1, Ordering::Relaxed)
            }
            None => {
                delta.added.push(node_name.clone());
                next_generation.fetch_add(1, Ordering::Relaxed)
            }
        };
        by_node.insert(
            node_name,
            WorkerEndpointState {
                endpoint: normalized,
                generation,
            },
        );
    }

    for prev_node in &prev.sorted_nodes {
        if !by_node.contains_key(prev_node) {
            delta.removed.push(prev_node.clone());
        }
    }

    let mut sorted_nodes: Vec<String> = by_node.keys().cloned().collect();
    sorted_nodes.sort();
    delta.added.sort();
    delta.updated.sort();
    delta.removed.sort();

    Ok((
        EndpointSnapshot {
            by_node,
            sorted_nodes,
        },
        delta,
    ))
}

/// Pure, fail-closed extraction of ready `cw-metal-worker` endpoints from a
/// set of Kubernetes `EndpointSlice` objects.
///
/// Security invariants enforced on every slice and endpoint:
/// - Zero cross-namespace injection: slices whose `metadata.namespace` does
///   not exactly match `cfg.namespace` are rejected.
/// - Zero cross-service injection: slices without
///   `kubernetes.io/service-name == cfg.service_name` are rejected.
/// - Fail-closed readiness: endpoints with missing `conditions`,
///   `ready != Some(true)`, or `terminating == Some(true)` are excluded.
/// - Fail-closed identity & addressing: endpoints missing a valid `node_name`,
///   missing a valid matching TCP port, or carrying malformed/unspecified
///   addresses are excluded.
/// - Fail-closed transport: plaintext `http` is refused whenever
///   `tls_required` is true.
pub fn extract_endpoints_from_slices(
    cfg: &MetalEndpointSliceDiscoveryConfig,
    slices: &[EndpointSlice],
    tls_required: bool,
) -> Vec<MetalWorkerEndpoint> {
    if tls_required && cfg.scheme != "https" {
        tracing::error!(
            scheme = %cfg.scheme,
            "refusing plaintext EndpointSlice discovery while TLS/mTLS is required"
        );
        return Vec::new();
    }

    let mut ordered_slices: Vec<&EndpointSlice> = slices.iter().collect();
    ordered_slices.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));

    let mut by_node: BTreeMap<String, MetalWorkerEndpoint> = BTreeMap::new();

    for slice in ordered_slices {
        let slice_name = slice.metadata.name.as_deref().unwrap_or("<unnamed>");
        if slice.metadata.namespace.as_deref() != Some(cfg.namespace.as_str()) {
            tracing::warn!(
                slice = %slice_name,
                slice_namespace = ?slice.metadata.namespace,
                expected_namespace = %cfg.namespace,
                "ignoring EndpointSlice from unexpected namespace (fail-closed)"
            );
            continue;
        }
        let service_label = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
            .map(String::as_str);
        if service_label != Some(cfg.service_name.as_str()) {
            tracing::warn!(
                slice = %slice_name,
                service_label = ?service_label,
                expected_service = %cfg.service_name,
                "ignoring EndpointSlice with mismatched service label (fail-closed)"
            );
            continue;
        }

        let Some(port) = resolve_slice_tcp_port(cfg, slice) else {
            tracing::warn!(
                slice = %slice_name,
                port_name = ?cfg.port_name,
                explicit_port = ?cfg.explicit_port,
                "ignoring EndpointSlice without matching TCP control port (fail-closed)"
            );
            continue;
        };

        let address_type = slice.address_type.as_str();
        if !matches!(address_type, "IPv4" | "IPv6" | "FQDN") {
            tracing::warn!(
                slice = %slice_name,
                address_type = %address_type,
                "ignoring EndpointSlice with unsupported addressType"
            );
            continue;
        }

        for endpoint in slice.endpoints.as_deref().unwrap_or(&[]) {
            let Some(conditions) = endpoint.conditions.as_ref() else {
                continue;
            };
            if conditions.ready != Some(true) || conditions.terminating == Some(true) {
                continue;
            }
            let Some(node_name) = endpoint.node_name.as_deref().map(str::trim).filter(|n| {
                !n.is_empty()
                    && !n
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/')
            }) else {
                tracing::warn!(
                    slice = %slice_name,
                    "ignoring ready EndpointSlice endpoint missing valid nodeName"
                );
                continue;
            };

            let Some(raw_addr) = endpoint.addresses.first().map(String::as_str) else {
                continue;
            };
            let Some(formatted_host) = format_validated_host(address_type, raw_addr) else {
                tracing::warn!(
                    slice = %slice_name,
                    node = %node_name,
                    address_type = %address_type,
                    raw_addr = %raw_addr,
                    "ignoring EndpointSlice endpoint with invalid address"
                );
                continue;
            };

            let base_url = format!("{}://{formatted_host}:{port}", cfg.scheme);
            if let Some(prev) = by_node.get(node_name)
                && prev.base_url != base_url
            {
                tracing::warn!(
                    node = %node_name,
                    kept_url = %prev.base_url,
                    ignored_url = %base_url,
                    "multiple ready EndpointSlice endpoints reported for same node; keeping deterministic first entry"
                );
                continue;
            }
            by_node.insert(
                node_name.to_owned(),
                MetalWorkerEndpoint {
                    node_name: node_name.to_owned(),
                    base_url,
                },
            );
        }
    }

    by_node.into_values().collect()
}

fn resolve_slice_tcp_port(
    cfg: &MetalEndpointSliceDiscoveryConfig,
    slice: &EndpointSlice,
) -> Option<u16> {
    let ports = slice.ports.as_deref().unwrap_or(&[]);
    let is_tcp = |protocol: Option<&str>| matches!(protocol, None | Some("TCP"));
    let valid_u16 = |p: Option<i32>| p.and_then(|v| u16::try_from(v).ok()).filter(|&v| v > 0);

    match (&cfg.port_name, cfg.explicit_port) {
        (Some(name), Some(expected)) => ports.iter().find_map(|ep_port| {
            if ep_port.name.as_deref() == Some(name.as_str())
                && is_tcp(ep_port.protocol.as_deref())
                && valid_u16(ep_port.port) == Some(expected)
            {
                Some(expected)
            } else {
                None
            }
        }),
        (Some(name), None) => ports.iter().find_map(|ep_port| {
            if ep_port.name.as_deref() == Some(name.as_str()) && is_tcp(ep_port.protocol.as_deref())
            {
                valid_u16(ep_port.port)
            } else {
                None
            }
        }),
        (None, Some(expected)) => {
            if ports.is_empty() {
                Some(expected)
            } else {
                ports.iter().find_map(|ep_port| {
                    if is_tcp(ep_port.protocol.as_deref())
                        && valid_u16(ep_port.port) == Some(expected)
                    {
                        Some(expected)
                    } else {
                        None
                    }
                })
            }
        }
        (None, None) => None,
    }
}

fn format_validated_host(address_type: &str, raw_addr: &str) -> Option<String> {
    let trimmed = raw_addr.trim();
    match address_type {
        "IPv4" => {
            let ip: Ipv4Addr = trimmed.parse().ok()?;
            (!ip.is_unspecified()).then(|| ip.to_string())
        }
        "IPv6" => {
            let ip: Ipv6Addr = trimmed.parse().ok()?;
            (!ip.is_unspecified()).then(|| format!("[{ip}]"))
        }
        "FQDN" => {
            let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
            is_valid_k8s_dns_subdomain(&normalized).then_some(normalized)
        }
        _ => None,
    }
}

pub(super) fn is_valid_k8s_dns_label(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_k8s_dns_subdomain(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 253 && raw.split('.').all(is_valid_k8s_dns_label)
}

/// Continuously watches Kubernetes `EndpointSlice` resources in `cfg.namespace`
/// matching `kubernetes.io/service-name=<service>` and atomically updates
/// `registry` without restarting orchestration.
pub(super) async fn run_endpoint_slice_watcher(
    cfg: MetalEndpointSliceDiscoveryConfig,
    mut kube_client: Option<kube::Client>,
    registry: Arc<EndpointRegistry>,
    shutdown: Arc<AtomicBool>,
) {
    let mut backoff = WATCH_INITIAL_BACKOFF;
    while !shutdown.load(Ordering::Acquire) {
        let client = match kube_client.clone() {
            Some(client) => client,
            None => match kube::Client::try_default().await {
                Ok(client) => {
                    kube_client = Some(client.clone());
                    client
                }
                Err(err) => {
                    tracing::warn!(
                        namespace = %cfg.namespace,
                        service = %cfg.service_name,
                        error = %err,
                        "failed to initialize Kubernetes client for metal worker EndpointSlice discovery; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
                    continue;
                }
            },
        };

        match watch_endpoint_slices_once(&cfg, &client, &registry, &shutdown).await {
            Ok(()) => {
                backoff = WATCH_INITIAL_BACKOFF;
            }
            Err(err) => {
                tracing::warn!(
                    namespace = %cfg.namespace,
                    service = %cfg.service_name,
                    error = %err,
                    "metal worker EndpointSlice watch interrupted; reconnecting"
                );
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
            }
        }
    }
}

async fn watch_endpoint_slices_once(
    cfg: &MetalEndpointSliceDiscoveryConfig,
    client: &kube::Client,
    registry: &EndpointRegistry,
    shutdown: &AtomicBool,
) -> anyhow::Result<()> {
    let api: Api<EndpointSlice> = Api::namespaced(client.clone(), &cfg.namespace);
    let selector = cfg.label_selector();
    let list = api
        .list(&ListParams::default().labels(&selector))
        .await
        .with_context(|| {
            format!(
                "list EndpointSlices for service {} in namespace {}",
                cfg.service_name, cfg.namespace
            )
        })?;

    let mut slices: BTreeMap<String, EndpointSlice> = BTreeMap::new();
    for slice in list.items {
        if let Some(name) = slice.metadata.name.clone() {
            slices.insert(name, slice);
        }
    }
    apply_slice_map(cfg, &slices, registry)?;

    let mut resource_version = list.metadata.resource_version.unwrap_or_default();
    let watch_params = WatchParams::default()
        .labels(&selector)
        .timeout(WATCH_TIMEOUT_SECS);
    let stream = api
        .watch(&watch_params, &resource_version)
        .await
        .with_context(|| {
            format!(
                "watch EndpointSlices for service {} in namespace {}",
                cfg.service_name, cfg.namespace
            )
        })?;
    futures_util::pin_mut!(stream);

    while !shutdown.load(Ordering::Acquire) {
        let Some(event) = stream
            .try_next()
            .await
            .context("read EndpointSlice watch event")?
        else {
            return Ok(());
        };
        match event {
            WatchEvent::Added(slice) | WatchEvent::Modified(slice) => {
                if let Some(rv) = slice.metadata.resource_version.as_deref() {
                    resource_version = rv.to_owned();
                }
                if let Some(name) = slice.metadata.name.clone() {
                    slices.insert(name, slice);
                    apply_slice_map(cfg, &slices, registry)?;
                }
            }
            WatchEvent::Deleted(slice) => {
                if let Some(rv) = slice.metadata.resource_version.as_deref() {
                    resource_version = rv.to_owned();
                }
                if let Some(name) = slice.metadata.name.as_deref() {
                    slices.remove(name);
                    apply_slice_map(cfg, &slices, registry)?;
                }
            }
            WatchEvent::Bookmark(bookmark) => {
                if !bookmark.metadata.resource_version.is_empty() {
                    resource_version = bookmark.metadata.resource_version;
                }
            }
            WatchEvent::Error(status) => {
                bail!(
                    "EndpointSlice watch error (code={}): {}",
                    status.code,
                    status.message
                );
            }
        }
    }
    let _ = resource_version;
    Ok(())
}

fn apply_slice_map(
    cfg: &MetalEndpointSliceDiscoveryConfig,
    slices: &BTreeMap<String, EndpointSlice>,
    registry: &EndpointRegistry,
) -> anyhow::Result<()> {
    let slice_vec: Vec<EndpointSlice> = slices.values().cloned().collect();
    let endpoints = extract_endpoints_from_slices(cfg, &slice_vec, registry.tls_required);
    let delta = registry.apply_fleet(endpoints)?;
    if !delta.is_empty() {
        tracing::info!(
            namespace = %cfg.namespace,
            service = %cfg.service_name,
            added = ?delta.added,
            updated = ?delta.updated,
            removed = ?delta.removed,
            total = registry.len(),
            "reconciled dynamic metal worker fleet from EndpointSlices"
        );
    }
    Ok(())
}

impl MetalDriver {
    /// Construct a [`MetalDriver`] wired with an optional [`kube::Client`] for
    /// single-namespace `EndpointSlice` fleet discovery.
    pub fn new_with_kube(
        config: MetalDriverConfig,
        kube_client: Option<kube::Client>,
    ) -> anyhow::Result<Self> {
        let authority = match config.epoch_authority.clone() {
            Some(authority) => authority,
            None => {
                tracing::warn!(
                    "CW_METAL_EPOCH_AUTHORITY_SEED_FILE and CW_METAL_EPOCH_AUTHORITY_SEED_HEX are unset; generating ephemeral Ed25519 epoch authority so worker inline workspace binding will fall back to BindWorkspace"
                );
                codewire_metal_types::migration::EpochAuthority::generate()
            }
        };
        let overlay = Arc::new(
            codewire_metal_types::overlay::InMemoryOverlayDataplane::new(authority.verifier()),
        );
        Self::new_with_overlay_and_kube(config, authority, overlay, kube_client)
    }

    /// Construct a shared [`RuntimeDriver`](crate::runtime::RuntimeDriver)
    /// forwarding an optional [`kube::Client`] for dynamic discovery.
    pub fn shared_with_kube(
        config: MetalDriverConfig,
        kube_client: Option<kube::Client>,
    ) -> anyhow::Result<Arc<dyn crate::runtime::RuntimeDriver>> {
        Ok(Arc::new(Self::new_with_kube(config, kube_client)?))
    }

    #[cfg(test)]
    pub(super) fn new_with_manual_discovery(config: MetalDriverConfig) -> anyhow::Result<Self> {
        let authority = config
            .epoch_authority
            .clone()
            .unwrap_or_else(codewire_metal_types::migration::EpochAuthority::generate);
        let overlay = Arc::new(
            codewire_metal_types::overlay::InMemoryOverlayDataplane::new(authority.verifier()),
        );
        Self::new_inner(
            config,
            authority,
            overlay,
            super::worker_pool::DiscoveryWatchMode::Manual,
        )
    }

    /// Return the currently active `cw-metal-worker` endpoints from the
    /// lock-free fleet snapshot.
    pub fn active_endpoints(&self) -> Vec<MetalWorkerEndpoint> {
        self.endpoints.all_endpoints()
    }

    /// Atomically replace the active worker fleet and reconcile scheduler state
    /// without restarting orchestration (#9048).
    pub fn apply_discovered_endpoints(
        &self,
        endpoints: Vec<MetalWorkerEndpoint>,
    ) -> anyhow::Result<FleetDelta> {
        let delta = self.endpoints.apply_fleet(endpoints)?;
        let snap = self.endpoints.snapshot();
        self.scheduler.reconcile_nodes(&snap.by_node);
        Ok(delta)
    }

    /// Reconcile a snapshot of Kubernetes `EndpointSlice` objects through the
    /// exact fail-closed parser used by the live watcher (rejecting wrong
    /// namespaces, wrong service labels, and non-ready/terminating endpoints).
    pub fn reconcile_endpoint_slices(
        &self,
        slices: &[EndpointSlice],
    ) -> anyhow::Result<FleetDelta> {
        let cfg = self.config.discovery.as_ref().ok_or_else(|| {
            anyhow!("EndpointSlice discovery is not configured on this MetalDriver")
        })?;
        let extracted = extract_endpoints_from_slices(cfg, slices, self.config.tls.is_some());
        self.apply_discovered_endpoints(extracted)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn test_discovery_cfg(scheme: &str) -> MetalEndpointSliceDiscoveryConfig {
        MetalEndpointSliceDiscoveryConfig {
            namespace: "prod".to_owned(),
            service_name: "cw-metal-worker".to_owned(),
            port_name: Some("control".to_owned()),
            explicit_port: None,
            scheme: scheme.to_owned(),
        }
    }

    fn make_slice(
        name: &str,
        namespace: Option<&str>,
        service_label: Option<&str>,
        address_type: &str,
        ports: Vec<(&str, i32, Option<&str>)>,
        endpoints: Vec<Endpoint>,
    ) -> EndpointSlice {
        let mut labels = BTreeMap::new();
        if let Some(svc) = service_label {
            labels.insert(SERVICE_NAME_LABEL.to_owned(), svc.to_owned());
        }
        EndpointSlice {
            address_type: address_type.to_owned(),
            endpoints: Some(endpoints),
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: namespace.map(ToOwned::to_owned),
                labels: (!labels.is_empty()).then_some(labels),
                ..Default::default()
            },
            ports: Some(
                ports
                    .into_iter()
                    .map(|(n, p, proto)| EndpointPort {
                        name: Some(n.to_owned()),
                        port: Some(p),
                        protocol: proto.map(ToOwned::to_owned),
                        app_protocol: None,
                    })
                    .collect(),
            ),
        }
    }

    fn make_endpoint(
        node_name: Option<&str>,
        addr: &str,
        ready: Option<bool>,
        terminating: Option<bool>,
    ) -> Endpoint {
        Endpoint {
            addresses: vec![addr.to_owned()],
            conditions: Some(EndpointConditions {
                ready,
                serving: ready,
                terminating,
            }),
            node_name: node_name.map(ToOwned::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn discovery_config_parser_fails_closed_on_missing_namespace_bad_names_and_http() {
        let empty =
            MetalEndpointSliceDiscoveryConfig::from_env_lookup(&|_| None, true, true, false)
                .expect("unset is dormant");
        assert!(empty.is_none());

        // Missing namespace fails closed.
        let missing_ns = MetalEndpointSliceDiscoveryConfig::from_env_lookup(
            &|k| match k {
                CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV => Some("cw-metal-worker".into()),
                _ => None,
            },
            true,
            true,
            false,
        );
        assert!(missing_ns.is_err());

        // Invalid cross-namespace / traversal namespace fails closed.
        for bad_ns in ["prod/other", "..", "PROD", "-prod"] {
            assert!(
                MetalEndpointSliceDiscoveryConfig::from_env_lookup(
                    &|k| match k {
                        CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV => {
                            Some("cw-metal-worker".into())
                        }
                        CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV => Some(bad_ns.into()),
                        _ => None,
                    },
                    true,
                    true,
                    false,
                )
                .is_err()
            );
        }

        // Plaintext http forbidden when TLS required or without explicit allow_insecure_http.
        let http_with_tls = MetalEndpointSliceDiscoveryConfig::from_env_lookup(
            &|k| match k {
                CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV => Some("cw-metal-worker".into()),
                CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV => Some("prod".into()),
                CW_METAL_DISCOVERY_SCHEME_ENV => Some("http".into()),
                _ => None,
            },
            true,
            true,
            false,
        );
        assert!(http_with_tls.is_err());

        let valid = MetalEndpointSliceDiscoveryConfig::from_env_lookup(
            &|k| match k {
                CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV => Some("cw-metal-worker".into()),
                CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV => Some("prod".into()),
                _ => None,
            },
            true,
            true,
            false,
        )
        .expect("valid https discovery")
        .expect("some");
        assert_eq!(valid.namespace, "prod");
        assert_eq!(valid.service_name, "cw-metal-worker");
        assert_eq!(valid.port_name.as_deref(), Some("control"));
        assert_eq!(valid.scheme, "https");
    }

    #[test]
    fn extract_endpoints_enforces_namespace_service_readiness_and_port_invariants() {
        let cfg = test_discovery_cfg("https");
        let slices = vec![
            // Valid slice with 1 ready, 1 not-ready, 1 terminating, 1 missing conditions, 1 missing nodeName.
            make_slice(
                "cw-metal-worker-abc",
                Some("prod"),
                Some("cw-metal-worker"),
                "IPv4",
                vec![
                    ("metrics", 9461, Some("TCP")),
                    ("control", 9443, Some("TCP")),
                ],
                vec![
                    make_endpoint(Some("node-1"), "10.92.1.10", Some(true), Some(false)),
                    make_endpoint(
                        Some("node-not-ready"),
                        "10.92.1.11",
                        Some(false),
                        Some(false),
                    ),
                    make_endpoint(Some("node-term"), "10.92.1.12", Some(true), Some(true)),
                    make_endpoint(Some("node-unknown"), "10.92.1.13", None, Some(false)),
                    Endpoint {
                        addresses: vec!["10.92.1.14".to_owned()],
                        conditions: None,
                        node_name: Some("node-no-cond".to_owned()),
                        ..Default::default()
                    },
                    make_endpoint(None, "10.92.1.15", Some(true), Some(false)),
                    make_endpoint(
                        Some("node-bad-ip"),
                        "10.92.1.1@evil",
                        Some(true),
                        Some(false),
                    ),
                    make_endpoint(Some("node-unspec"), "0.0.0.0", Some(true), Some(false)),
                ],
            ),
            // Cross-namespace injection attempt must be dropped fail-closed.
            make_slice(
                "cw-metal-worker-evil-ns",
                Some("other-ns"),
                Some("cw-metal-worker"),
                "IPv4",
                vec![("control", 9443, Some("TCP"))],
                vec![make_endpoint(
                    Some("node-evil-ns"),
                    "10.92.9.9",
                    Some(true),
                    Some(false),
                )],
            ),
            // Cross-service slice must be dropped fail-closed.
            make_slice(
                "other-service-slice",
                Some("prod"),
                Some("other-service"),
                "IPv4",
                vec![("control", 9443, Some("TCP"))],
                vec![make_endpoint(
                    Some("node-evil-svc"),
                    "10.92.9.10",
                    Some(true),
                    Some(false),
                )],
            ),
            // Missing control port slice must be dropped fail-closed.
            make_slice(
                "cw-metal-worker-no-control-port",
                Some("prod"),
                Some("cw-metal-worker"),
                "IPv4",
                vec![("metrics", 9461, Some("TCP"))],
                vec![make_endpoint(
                    Some("node-no-port"),
                    "10.92.9.11",
                    Some(true),
                    Some(false),
                )],
            ),
            // Second valid IPv6 slice in same namespace.
            make_slice(
                "cw-metal-worker-v6",
                Some("prod"),
                Some("cw-metal-worker"),
                "IPv6",
                vec![("control", 9443, None)],
                vec![make_endpoint(Some("node-2"), "fd00::42", Some(true), None)],
            ),
        ];

        let extracted = extract_endpoints_from_slices(&cfg, &slices, true);
        assert_eq!(
            extracted,
            vec![
                MetalWorkerEndpoint {
                    node_name: "node-1".to_owned(),
                    base_url: "https://10.92.1.10:9443".to_owned(),
                },
                MetalWorkerEndpoint {
                    node_name: "node-2".to_owned(),
                    base_url: "https://[fd00::42]:9443".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn registry_swaps_snapshots_atomically_and_tracks_generations() {
        let reg = EndpointRegistry::new(
            vec![MetalWorkerEndpoint {
                node_name: "node-a".to_owned(),
                base_url: "https://10.92.1.1:9443".to_owned(),
            }],
            true,
        )
        .expect("init registry");
        let snap1 = reg.snapshot();
        let gen_a1 = snap1.by_node["node-a"].generation;

        // Add node-b and keep node-a unchanged -> node-a keeps generation.
        let delta = reg
            .apply_fleet(vec![
                MetalWorkerEndpoint {
                    node_name: "node-a".to_owned(),
                    base_url: "https://10.92.1.1:9443".to_owned(),
                },
                MetalWorkerEndpoint {
                    node_name: "node-b".to_owned(),
                    base_url: "https://10.92.1.2:9443".to_owned(),
                },
            ])
            .expect("add node-b");
        assert_eq!(delta.added, vec!["node-b"]);
        assert!(delta.updated.is_empty());
        assert!(delta.removed.is_empty());
        let snap2 = reg.snapshot();
        assert_eq!(snap2.by_node["node-a"].generation, gen_a1);
        assert_eq!(snap2.sorted_nodes, vec!["node-a", "node-b"]);

        // Rotate node-a IP and remove node-b.
        let delta = reg
            .apply_fleet(vec![MetalWorkerEndpoint {
                node_name: "node-a".to_owned(),
                base_url: "https://10.92.1.99:9443".to_owned(),
            }])
            .expect("update node-a and remove node-b");
        assert!(delta.added.is_empty());
        assert_eq!(delta.updated, vec!["node-a"]);
        assert_eq!(delta.removed, vec!["node-b"]);
        let snap3 = reg.snapshot();
        assert!(snap3.by_node["node-a"].generation > gen_a1);
        assert_eq!(snap3.sorted_nodes, vec!["node-a"]);

        // Reject plaintext endpoint when tls_required == true without mutating snapshot.
        assert!(
            reg.apply_fleet(vec![MetalWorkerEndpoint {
                node_name: "node-a".to_owned(),
                base_url: "http://10.92.1.99:9443".to_owned(),
            }])
            .is_err()
        );
        assert_eq!(
            reg.get("node-a").expect("still present").base_url,
            "https://10.92.1.99:9443"
        );
    }
}
