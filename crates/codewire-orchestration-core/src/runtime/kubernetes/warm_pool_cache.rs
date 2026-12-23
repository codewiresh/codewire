//! Short-TTL cluster metadata cache for Kubernetes access paths (#6790).
//!
//! Uses only orchestration's existing `get`/`list` RBAC and holds only public
//! object facts: never a credential, token or authorization decision.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::attestation;
use crate::runtime::NetworkPolicyFacts;
use crate::sandbox::client::{SandboxClient, direct_udp_port_range, pick_free_direct_udp_port};
#[cfg(test)]
use crate::sandbox::template::render_direct_warm_claimed_network_policy;
use crate::sandbox::template::{
    TemplateOpts, claimed_network_policy_name_for_profile, render_claimed_network_policy,
};

/// How long a verified Sandbox namespace is not read again.
const NAMESPACE_VERIFIED_TTL: Duration = Duration::from_secs(30);
/// How long a node's transport-zone label is not read again.
const TRANSPORT_ZONE_TTL: Duration = Duration::from_secs(60);
/// Age past which cached direct-UDP Service ports are re-listed live.
const DIRECT_UDP_PORTS_TTL: Duration = Duration::from_secs(30);
/// Age past which a cached live `cw-direct-warm-claimed` NetworkPolicy lookup
/// is re-fetched from Kubernetes.
const DIRECT_CLAIMED_POLICY_TTL: Duration = Duration::from_secs(30);
/// Age past which a locally confirmed direct-UDP Service endpoint (`ip:port`)
/// is re-read live from Kubernetes.
const DIRECT_UDP_ENDPOINT_TTL: Duration = Duration::from_secs(30);
/// Age past which a deferred-pending direct-UDP Service marker expires so
/// `BindWorkspace` / `RefreshAccess` falls back to live Service reads if a
/// background create did not complete.
const DIRECT_UDP_DEFERRED_TTL: Duration = Duration::from_secs(10);
const MAX_CACHED_DIRECT_UDP_ENDPOINTS: usize = 4096;

#[derive(Clone, Debug)]
enum DirectUdpEndpointEntry {
    Confirmed { endpoint: String, at: Instant },
    DeferredPending { at: Instant },
}

impl DirectUdpEndpointEntry {
    fn is_fresh(&self) -> bool {
        match self {
            Self::Confirmed { at, .. } => at.elapsed() < DIRECT_UDP_ENDPOINT_TTL,
            Self::DeferredPending { at } => at.elapsed() < DIRECT_UDP_DEFERRED_TTL,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedDirectClaimedPolicy {
    facts: Option<NetworkPolicyFacts>,
    checked_at: Instant,
}

#[derive(Clone, Debug)]
struct CachedDirectUdpPorts {
    used: BTreeSet<u16>,
    /// `(port, reserved_at)` reserved locally by environment ID so
    /// `delete_access` can release one freed port without wiping the whole
    /// namespace cache and concurrent `LIST` refreshes never drop ports whose
    /// `POST Service` was still in flight when the `LIST` started.
    env_ports: HashMap<String, (u16, Instant)>,
    checked_at: Instant,
}

type PoolKey = (String, String);

fn key(namespace: &str, pool: &str) -> PoolKey {
    (namespace.to_owned(), pool.to_owned())
}

#[derive(Default)]
pub(crate) struct WarmPoolCache {
    verified_namespaces: Mutex<HashMap<String, Instant>>,
    /// Singleflight lock coalescing `ensure_namespace` lookups across a burst
    /// so concurrent creates share one Namespace verification per TTL window.
    namespace_refresh: tokio::sync::Mutex<()>,
    transport_zones: Mutex<HashMap<String, (Option<String>, Instant)>>,
    direct_udp_ports: Mutex<HashMap<PoolKey, CachedDirectUdpPorts>>,
    /// Singleflight lock coalescing cold/expired `used_direct_udp_ports` LIST
    /// refreshes so a 100-way burst executes one Service LIST instead of 100.
    direct_udp_refresh: tokio::sync::Mutex<()>,
    /// Public `ip:port` endpoints (or deferred-pending markers) of direct-UDP
    /// LoadBalancer Services owned by this replica, keyed by
    /// `(namespace, environment_id)`, so immediate `BindWorkspace` grants
    /// avoid redundant `GET Service` reads.
    direct_udp_endpoints: Mutex<HashMap<PoolKey, DirectUdpEndpointEntry>>,
    direct_claimed_policies: Mutex<HashMap<(String, &'static str), CachedDirectClaimedPolicy>>,
    /// Singleflight lock coalescing `cw-direct-warm-claimed` NetworkPolicy GETs
    /// across a burst so 100 creates share one lookup per TTL window.
    direct_claimed_refresh: tokio::sync::Mutex<()>,
}

impl WarmPoolCache {
    pub(crate) fn namespace_verified(&self, namespace: &str) -> bool {
        self.verified_namespaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(namespace)
            .is_some_and(|at| at.elapsed() < NAMESPACE_VERIFIED_TTL)
    }

    pub(crate) fn record_namespace_verified(&self, namespace: &str) {
        self.verified_namespaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(namespace.to_owned(), Instant::now());
    }

    pub(crate) async fn lock_namespace_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.namespace_refresh.lock().await
    }

    pub(crate) fn transport_zone(&self, node: &str) -> Option<Option<String>> {
        self.transport_zones
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(node)
            .filter(|(_, at)| at.elapsed() < TRANSPORT_ZONE_TTL)
            .map(|(zone, _)| zone.clone())
    }

    pub(crate) fn record_transport_zone(&self, node: &str, zone: Option<String>) {
        self.transport_zones
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node.to_owned(), (zone, Instant::now()));
    }

    /// Merges the live set of allocated direct-UDP Service ports for
    /// `(namespace, lb_ip)` captured by a `LIST` that began at `list_started`.
    ///
    /// Local reservations still reflected in `used` keep their `env_ports`
    /// mapping so later `release_direct_udp_port` calls free them, and local
    /// reservations made at or after `list_started` are unioned into `used`
    /// so an in-flight `POST Service` is never dropped by a concurrent refresh.
    pub(crate) fn store_direct_udp_ports(
        &self,
        namespace: &str,
        lb_ip: &str,
        mut used: BTreeSet<u16>,
        list_started: Instant,
    ) {
        let mut guard = self
            .direct_udp_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cache_key = key(namespace, lb_ip);
        let mut env_ports = HashMap::new();
        if let Some(previous) = guard.get(&cache_key) {
            for (env_id, &(port, reserved_at)) in &previous.env_ports {
                if reserved_at >= list_started {
                    used.insert(port);
                    env_ports.insert(env_id.clone(), (port, reserved_at));
                } else if used.contains(&port) {
                    env_ports.insert(env_id.clone(), (port, reserved_at));
                }
            }
        }
        guard.insert(
            cache_key,
            CachedDirectUdpPorts {
                used,
                env_ports,
                checked_at: Instant::now(),
            },
        );
    }

    /// Picks and locally reserves a free direct-UDP port from the cached
    /// Service port set when fresh, avoiding a live `GET`+`LIST` on fresh
    /// creates (#6790). Returns `None` on cold, stale, or full cache so the
    /// caller reads live.
    pub(crate) fn reserve_direct_udp_port(
        &self,
        namespace: &str,
        lb_ip: &str,
        environment_id: &str,
        start: u16,
        end: u16,
    ) -> Option<u16> {
        let mut guard = self
            .direct_udp_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(&key(namespace, lb_ip))?;
        if entry.checked_at.elapsed() >= DIRECT_UDP_PORTS_TTL {
            return None;
        }
        let port = pick_free_direct_udp_port(environment_id, start, end, &entry.used).ok()?;
        entry.used.insert(port);
        entry
            .env_ports
            .insert(environment_id.to_owned(), (port, Instant::now()));
        Some(port)
    }

    /// Releases the locally reserved direct-UDP port for `environment_id` in
    /// `namespace` after `delete_access`, keeping the cached port set warm for
    /// concurrent burst creates instead of wiping the whole namespace entry.
    pub(crate) fn release_direct_udp_port(&self, namespace: &str, environment_id: &str) {
        let mut guard = self
            .direct_udp_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for ((ns, _), entry) in guard.iter_mut() {
            if ns == namespace
                && let Some((port, _)) = entry.env_ports.remove(environment_id)
            {
                entry.used.remove(&port);
            }
        }
        drop(guard);
        self.direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key(namespace, environment_id));
    }

    pub(crate) fn record_direct_udp_endpoint(&self, namespace: &str, rendering: &TemplateOpts) {
        if !rendering.direct_udp_lb_enabled || rendering.direct_udp_lb_port == 0 {
            return;
        }
        let Ok(ip) = rendering
            .direct_udp_lb_ip
            .trim()
            .parse::<std::net::IpAddr>()
        else {
            return;
        };
        let endpoint = match ip {
            std::net::IpAddr::V4(ip) => format!("{ip}:{}", rendering.direct_udp_lb_port),
            std::net::IpAddr::V6(ip) => format!("[{ip}]:{}", rendering.direct_udp_lb_port),
        };
        let mut guard = self
            .direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_CACHED_DIRECT_UDP_ENDPOINTS {
            guard.retain(|_, entry| entry.is_fresh());
        }
        if guard.len() < MAX_CACHED_DIRECT_UDP_ENDPOINTS {
            guard.insert(
                key(namespace, &rendering.environment_id),
                DirectUdpEndpointEntry::Confirmed {
                    endpoint,
                    at: Instant::now(),
                },
            );
        }
    }

    pub(crate) fn mark_direct_udp_endpoint_deferred(&self, namespace: &str, environment_id: &str) {
        let mut guard = self
            .direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_CACHED_DIRECT_UDP_ENDPOINTS {
            guard.retain(|_, entry| entry.is_fresh());
        }
        if guard.len() < MAX_CACHED_DIRECT_UDP_ENDPOINTS {
            guard.insert(
                key(namespace, environment_id),
                DirectUdpEndpointEntry::DeferredPending { at: Instant::now() },
            );
        }
    }

    pub(crate) fn clear_deferred_direct_udp_endpoint(&self, namespace: &str, environment_id: &str) {
        let mut guard = self
            .direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cache_key = key(namespace, environment_id);
        if matches!(
            guard.get(&cache_key),
            Some(DirectUdpEndpointEntry::DeferredPending { .. })
        ) {
            guard.remove(&cache_key);
        }
    }

    pub(crate) fn is_direct_udp_endpoint_deferred(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> bool {
        self.direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(namespace, environment_id))
            .is_some_and(|entry| {
                matches!(entry, DirectUdpEndpointEntry::DeferredPending { .. }) && entry.is_fresh()
            })
    }

    pub(crate) fn cached_direct_udp_endpoint(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> Option<String> {
        self.direct_udp_endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(namespace, environment_id))
            .and_then(|entry| match entry {
                DirectUdpEndpointEntry::Confirmed { endpoint, .. } if entry.is_fresh() => {
                    Some(endpoint.clone())
                }
                _ => None,
            })
    }

    /// Acquires the singleflight guard around a cold/stale direct-UDP Service LIST.
    pub(crate) async fn lock_direct_udp_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.direct_udp_refresh.lock().await
    }

    pub(crate) fn cached_direct_claimed_policy(
        &self,
        namespace: &str,
        policy_name: &'static str,
    ) -> Option<Option<NetworkPolicyFacts>> {
        self.direct_claimed_policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(namespace.to_owned(), policy_name))
            .filter(|entry| entry.checked_at.elapsed() < DIRECT_CLAIMED_POLICY_TTL)
            .map(|entry| entry.facts.clone())
    }

    pub(crate) fn store_direct_claimed_policy(
        &self,
        namespace: &str,
        policy_name: &'static str,
        facts: Option<NetworkPolicyFacts>,
    ) {
        self.direct_claimed_policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                (namespace.to_owned(), policy_name),
                CachedDirectClaimedPolicy {
                    facts,
                    checked_at: Instant::now(),
                },
            );
    }

    pub(crate) async fn lock_direct_claimed_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.direct_claimed_refresh.lock().await
    }
}

/// Verifies that `namespace` exists, coalescing concurrent cold or expired
/// lookups behind a singleflight lock so a burst issues one Namespace GET per
/// `NAMESPACE_VERIFIED_TTL` window. Errors are not cached so subsequent callers
/// retry live.
pub(crate) async fn ensure_namespace_verified_with<F, Fut>(
    cache: &WarmPoolCache,
    namespace: &str,
    ensure: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    if cache.namespace_verified(namespace) {
        return Ok(());
    }
    let _refresh_guard = cache.lock_namespace_refresh().await;
    if cache.namespace_verified(namespace) {
        return Ok(());
    }
    ensure().await?;
    cache.record_namespace_verified(namespace);
    Ok(())
}

async fn resolve_create_access_opts_with<F, Fut>(
    cache: &Arc<WarmPoolCache>,
    namespace: &str,
    mut rendering: TemplateOpts,
    list_used: F,
) -> anyhow::Result<TemplateOpts>
where
    F: FnOnce(TemplateOpts) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<BTreeSet<u16>>>,
{
    if rendering.direct_udp_lb_enabled && rendering.direct_udp_lb_port == 0 {
        let lb_ip = rendering.direct_udp_lb_ip.trim().to_owned();
        if !lb_ip.is_empty() {
            let (start, end) = direct_udp_port_range(&rendering)?;
            let port = if let Some(port) = cache.reserve_direct_udp_port(
                namespace,
                &lb_ip,
                &rendering.environment_id,
                start,
                end,
            ) {
                Some(port)
            } else {
                let _refresh_guard = cache.lock_direct_udp_refresh().await;
                match cache.reserve_direct_udp_port(
                    namespace,
                    &lb_ip,
                    &rendering.environment_id,
                    start,
                    end,
                ) {
                    Some(port) => Some(port),
                    None => {
                        let list_started = Instant::now();
                        let used = list_used(rendering.clone()).await?;
                        cache.store_direct_udp_ports(namespace, &lb_ip, used, list_started);
                        cache.reserve_direct_udp_port(
                            namespace,
                            &lb_ip,
                            &rendering.environment_id,
                            start,
                            end,
                        )
                    }
                }
            };
            if let Some(port) = port {
                rendering.direct_udp_lb_port = i64::from(port);
            }
        }
    }
    Ok(rendering)
}

async fn resolve_create_access_opts(
    cache: &Arc<WarmPoolCache>,
    sandboxes: &SandboxClient,
    namespace: &str,
    rendering: TemplateOpts,
) -> anyhow::Result<TemplateOpts> {
    resolve_create_access_opts_with(cache, namespace, rendering, |opts| async move {
        sandboxes.used_direct_udp_ports(&opts).await
    })
    .await
}

/// Ensures the access stack for a brand-new create, allocating its direct-UDP
/// LoadBalancer port from `cache` when fresh so `ensure_access_stack` executes
/// as one parallel K8s round-trip instead of `GET`+`LIST`+`POST` (#6790).
pub(crate) async fn ensure_create_access(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    namespace: &str,
    rendering: TemplateOpts,
) -> anyhow::Result<()> {
    let sandboxes = SandboxClient::new(client.clone(), namespace);
    let rendering = resolve_create_access_opts(cache, &sandboxes, namespace, rendering).await?;
    sandboxes.ensure_access_stack(&rendering).await?;
    cache.record_direct_udp_endpoint(namespace, &rendering);
    Ok(())
}

/// Whether a fresh direct warm-Pod create may defer `cw-tailnet-udp-<env>`
/// Service creation asynchronously post-`running`.
///
/// Safe only in broker mode on `standard` where `pod-runtime`'s
/// `HostTailnetGuard` runs `sync_direct_udp_endpoints` with
/// `DIRECT_UDP_EMPTY_REFRESH_BACKOFF` (`[500ms, 1s, 2s, 4s, 8s]`), so empty
/// endpoints on initial `BindWorkspace` self-heal as soon as the deferred
/// Service lands without stalling DERP connectivity or falling back
/// permanently. Non-broker creates keep synchronous pre-bind creation.
pub(crate) fn can_defer_direct_udp_service(rendering: &TemplateOpts) -> bool {
    rendering.hosted_egress.is_some()
        && rendering.direct_udp_lb_enabled
        && !rendering.direct_udp_lb_ip.trim().is_empty()
        && rendering.runtime_profile_spec().profile
            == crate::sandbox::template::RUNTIME_PROFILE_STANDARD
}

/// Ensures only the bind-required direct-UDP Service before `BindWorkspace` on
/// a direct warm create (`cw-daemon-<env>` and `cw-daemon-net-<env>` run
/// overlapped with `bound -> access_ready`, or `cw-daemon-<env>` is deferred
/// post-`running` once `cw-direct-warm-claimed` is verified). When
/// [`can_defer_direct_udp_service`] holds, marks the endpoint deferred-pending
/// and returns [`crate::runtime::PreBindAccess::DirectUdpDeferred`] with zero
/// synchronous K8s writes.
pub(crate) async fn ensure_pre_bind_create_access(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    namespace: &str,
    rendering: TemplateOpts,
) -> anyhow::Result<crate::runtime::PreBindAccess> {
    if can_defer_direct_udp_service(&rendering) {
        cache.mark_direct_udp_endpoint_deferred(namespace, &rendering.environment_id);
        return Ok(crate::runtime::PreBindAccess::DirectUdpDeferred);
    }
    let sandboxes = SandboxClient::new(client.clone(), namespace);
    let rendering = resolve_create_access_opts(cache, &sandboxes, namespace, rendering).await?;
    sandboxes.ensure_pre_bind_access_stack(&rendering).await?;
    cache.record_direct_udp_endpoint(namespace, &rendering);
    Ok(crate::runtime::PreBindAccess::Complete)
}

/// Creates a deferred `cw-tailnet-udp-<env>` LoadBalancer Service on the
/// low-concurrency background lane post-`running`, recording its confirmed
/// `ip:port` in `cache` on success or clearing the deferred-pending marker on
/// failure so subsequent `RefreshAccess` calls read live.
pub(crate) async fn ensure_deferred_direct_udp_service(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    namespace: &str,
    rendering: TemplateOpts,
) -> anyhow::Result<()> {
    let sandboxes = SandboxClient::new(client.clone(), namespace);
    let env_id = rendering.environment_id.clone();
    let rendering = match resolve_create_access_opts(cache, &sandboxes, namespace, rendering).await
    {
        Ok(rendering) => rendering,
        Err(error) => {
            cache.clear_deferred_direct_udp_endpoint(namespace, &env_id);
            return Err(error);
        }
    };
    if let Err(error) = sandboxes
        .ensure_direct_udp_service_background(&rendering)
        .await
    {
        cache.clear_deferred_direct_udp_endpoint(namespace, &env_id);
        return Err(error);
    }
    cache.record_direct_udp_endpoint(namespace, &rendering);
    Ok(())
}

/// Returns the environment's direct-UDP endpoint from `cache` when freshly
/// confirmed created by this replica, returns empty immediately without a
/// `GET Service` when freshly marked deferred-pending on this replica, and
/// otherwise reads the live Service.
pub(crate) async fn direct_udp(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    placement: &crate::runtime::Placement,
    environment_id: &str,
) -> Vec<String> {
    if let Some(endpoint) = cache.cached_direct_udp_endpoint(&placement.namespace, environment_id) {
        return vec![endpoint];
    }
    if cache.is_direct_udp_endpoint_deferred(&placement.namespace, environment_id) {
        return Vec::new();
    }
    attestation::direct_udp_endpoints(client, &placement.namespace, environment_id).await
}

/// Whether a static cluster-owned claimed NetworkPolicy (`cw-direct-warm-claimed`,
/// `cw-direct-warm-claimed-gvisor`, or `cw-confidential-claimed`) can govern a
/// direct Pod rendered for `rendering` (#7838).
pub(crate) fn direct_warm_claimed_covers_profile(_rendering: &TemplateOpts) -> bool {
    true
}

/// Whether the static cluster-owned claimed NetworkPolicy for `rendering`'s
/// runtime profile (`cw-direct-warm-claimed`, `cw-direct-warm-claimed-gvisor`,
/// or `cw-confidential-claimed`) is present in `namespace` and matches
/// `rendering`'s exact policy rules, allowing direct Pod creates and lifecycle
/// transitions to skip per-environment `cw-daemon-net-<env>` creation (#7838).
/// Fails closed (`false`) on absence, drift, or read error.
pub(crate) async fn direct_warm_claimed_policy_current_with<F, Fut>(
    cache: &Arc<WarmPoolCache>,
    namespace: &str,
    rendering: &TemplateOpts,
    fetch_live: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Option<NetworkPolicyFacts>>>,
{
    if !direct_warm_claimed_covers_profile(rendering) {
        return false;
    }
    if !(rendering.network_policy_management.is_empty()
        || rendering.network_policy_management == "Managed")
    {
        return false;
    }
    let profile = rendering.runtime_profile_spec().profile;
    let policy_name = claimed_network_policy_name_for_profile(profile.as_str());
    let mut policy_opts = rendering.clone();
    if policy_opts.direct_udp_lb_enabled && policy_opts.direct_udp_lb_port == 0 {
        policy_opts.direct_udp_lb_port = 1;
    }
    let Ok(expected) =
        attestation::rendered_network_policy(render_claimed_network_policy(&policy_opts))
    else {
        return false;
    };
    let live = if let Some(cached) = cache.cached_direct_claimed_policy(namespace, policy_name) {
        cached
    } else {
        let _refresh_guard = cache.lock_direct_claimed_refresh().await;
        if let Some(cached) = cache.cached_direct_claimed_policy(namespace, policy_name) {
            cached
        } else {
            match fetch_live().await {
                Ok(live) => {
                    cache.store_direct_claimed_policy(namespace, policy_name, live.clone());
                    live
                }
                Err(error) => {
                    tracing::debug!(
                        namespace,
                        policy = policy_name,
                        %error,
                        "failed to read cluster-owned claimed NetworkPolicy; falling back to per-env NetworkPolicy"
                    );
                    return false;
                }
            }
        }
    };
    live.as_ref().is_some_and(|live| {
        if policy_name == crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY {
            crate::egress::lockdown::direct_warm_claimed_facts_match(live, &expected)
        } else {
            live == &expected
        }
    })
}

/// Checks [`direct_warm_claimed_policy_current_with`] against the live cluster.
pub(crate) async fn direct_warm_claimed_policy_current(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    namespace: &str,
    rendering: &TemplateOpts,
) -> bool {
    let policy_name =
        claimed_network_policy_name_for_profile(rendering.runtime_profile_spec().profile.as_str());
    direct_warm_claimed_policy_current_with(cache, namespace, rendering, || {
        attestation::network_policy(client, namespace, policy_name)
    })
    .await
}

#[cfg(test)]
mod tests;
