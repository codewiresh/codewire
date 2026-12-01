//! Warm-pool readiness and member-PVC cache, plus short-TTL cluster metadata
//! (#6790).
//!
//! Uses only orchestration's existing `get`/`list` RBAC and holds only public
//! object facts: never a credential, token or authorization decision. While an
//! idle member sits in its pool, a background refresh resolves the workspace
//! PVC its Sandbox controls, so a claim's bind need not resolve it again. A
//! cached PVC is used only for the exact Sandbox UID the bind's live chain
//! read names; every other bind check still runs on live objects (#2034).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kube::api::DynamicObject;

use super::pools::{live_pool_current, members_current};
use super::warm_pools::pool_observed_by_capable_controller;
use crate::sandbox::client::{SandboxClient, WorkspacePvc};
use crate::sandbox::warm_pool::WarmPoolObjects;

/// Age past which a cached pool readiness answer is read live again. Set to 3x
/// the 2 s background refresh cadence so minor refresh jitter never causes a
/// spurious inline warm-create miss while `consume` still bounds slots tightly.
const POOL_STATE_TTL: Duration = Duration::from_secs(6);
/// Age past which a cached member PVC is not used.
const MEMBER_TTL: Duration = Duration::from_secs(30);
/// How long a verified Sandbox namespace is not read again.
const NAMESPACE_VERIFIED_TTL: Duration = Duration::from_secs(30);
/// How long a node's transport-zone label is not read again.
const TRANSPORT_ZONE_TTL: Duration = Duration::from_secs(60);
/// Concurrent refreshes of one pool closer together than this are dropped.
const REFRESH_DEBOUNCE: Duration = Duration::from_millis(500);

/// The workspace PVC an idle member's Sandbox controls, resolved by UID.
#[derive(Clone, Debug)]
pub(crate) struct CachedMember {
    pub sandbox_uid: String,
    pub pvc: WorkspacePvc,
    verified_at: Instant,
}

#[derive(Clone, Debug)]
struct CachedPool {
    revision: String,
    checked_at: Instant,
    claimable: bool,
    /// Ready members not yet reserved by an inline create since the refresh.
    available_slots: usize,
    /// Keyed by Sandbox name.
    members: HashMap<String, CachedMember>,
}

impl CachedPool {
    fn fresh_at(&self, revision: &str) -> bool {
        self.claimable && self.revision == revision && self.checked_at.elapsed() < POOL_STATE_TTL
    }
}

type PoolKey = (String, String);

fn key(namespace: &str, pool: &str) -> PoolKey {
    (namespace.to_owned(), pool.to_owned())
}

#[derive(Default)]
pub(crate) struct WarmPoolCache {
    pools: Mutex<HashMap<PoolKey, CachedPool>>,
    verified_namespaces: Mutex<HashMap<String, Instant>>,
    transport_zones: Mutex<HashMap<String, (Option<String>, Instant)>>,
    refreshing: Mutex<HashMap<PoolKey, Instant>>,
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

    /// A fresh claimable answer for the pool at `revision` with members.
    pub(crate) fn claimable(&self, namespace: &str, pool: &str, revision: &str) -> bool {
        self.pools
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(namespace, pool))
            .is_some_and(|entry| entry.fresh_at(revision) && !entry.members.is_empty())
    }

    /// Takes one unreserved ready member for an inline create; `false` when
    /// the cache holds none, so the create goes through Temporal.
    pub(crate) fn reserve_slot(&self, namespace: &str, pool: &str, revision: &str) -> bool {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        match pools.get_mut(&key(namespace, pool)) {
            Some(entry) if entry.fresh_at(revision) && entry.available_slots > 0 => {
                entry.available_slots -= 1;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn member(
        &self,
        namespace: &str,
        pool: &str,
        sandbox: &str,
    ) -> Option<CachedMember> {
        self.pools
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(namespace, pool))
            .and_then(|entry| entry.members.get(sandbox))
            .filter(|member| member.verified_at.elapsed() < MEMBER_TTL)
            .cloned()
    }

    /// Forgets a member once a claim has bound it.
    pub(crate) fn consume(&self, namespace: &str, pool: &str, sandbox: &str) {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = pools.get_mut(&key(namespace, pool)) {
            entry.members.remove(sandbox);
            entry.available_slots = entry.available_slots.min(entry.members.len());
        }
    }

    fn store(
        &self,
        namespace: &str,
        pool: &str,
        revision: &str,
        claimable: bool,
        members: HashMap<String, CachedMember>,
    ) {
        self.pools
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                key(namespace, pool),
                CachedPool {
                    revision: revision.to_owned(),
                    checked_at: Instant::now(),
                    claimable,
                    available_slots: members.len(),
                    members,
                },
            );
    }

    /// Whether a refresh of the pool may start now.
    pub(crate) fn begin_refresh(&self, namespace: &str, pool: &str) -> bool {
        let mut refreshing = self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = key(namespace, pool);
        if refreshing
            .get(&key)
            .is_some_and(|started| started.elapsed() < REFRESH_DEBOUNCE)
        {
            return false;
        }
        refreshing.insert(key, Instant::now());
        true
    }
}

/// Reads the pool as `pools::pool_state` does and, when it is claimable,
/// resolves each ready member's workspace PVC.
pub(crate) async fn refresh_pool(
    cache: &Arc<WarmPoolCache>,
    client: &kube::Client,
    namespace: &str,
    objects: &WarmPoolObjects,
) -> anyhow::Result<()> {
    let sandboxes = SandboxClient::new(client.clone(), namespace);
    let (pool, template) = sandboxes.warm_pool_objects(&objects.name).await?;
    let current = pool.as_ref().is_some_and(|pool| {
        pool_observed_by_capable_controller(pool)
            && live_pool_current(Some(pool), template.as_ref(), objects)
    });
    if !current {
        cache.store(
            namespace,
            &objects.name,
            &objects.revision,
            false,
            HashMap::new(),
        );
        return Ok(());
    }
    let members = sandboxes.warm_pool_members(&objects.name).await?;
    if !members_current(&members, &objects.revision) {
        cache.store(
            namespace,
            &objects.name,
            &objects.revision,
            false,
            HashMap::new(),
        );
        return Ok(());
    }
    let mut cached = HashMap::new();
    for sandbox in members.iter().filter(|member| ready(member)) {
        if let (Some(name), Some(uid)) = (
            sandbox.metadata.name.as_deref(),
            sandbox.metadata.uid.as_deref(),
        ) && let Ok(pvc) = sandboxes.resolve_sandbox_workspace_pvc(sandbox, None).await
            && !matches!(pvc, WorkspacePvc::Claim { bound: false, .. })
        {
            cached.insert(
                name.to_owned(),
                CachedMember {
                    sandbox_uid: uid.to_owned(),
                    pvc,
                    verified_at: Instant::now(),
                },
            );
        }
    }
    cache.store(namespace, &objects.name, &objects.revision, true, cached);
    Ok(())
}

/// A live, Ready member Sandbox.
fn ready(sandbox: &DynamicObject) -> bool {
    sandbox.metadata.deletion_timestamp.is_none()
        && sandbox
            .data
            .pointer("/status/conditions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|conditions| {
                conditions.iter().any(|condition| {
                    condition.get("type").and_then(serde_json::Value::as_str) == Some("Ready")
                        && condition.get("status").and_then(serde_json::Value::as_str)
                            == Some("True")
                })
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "sandboxes";
    const POOL: &str = "cw-pool-a";

    fn member(uid: &str) -> CachedMember {
        CachedMember {
            sandbox_uid: uid.to_owned(),
            pvc: WorkspacePvc::VolumeLess,
            verified_at: Instant::now(),
        }
    }

    #[test]
    fn a_slot_is_reserved_once_per_cached_member() {
        let cache = WarmPoolCache::default();
        cache.store(
            NS,
            POOL,
            "r1",
            true,
            HashMap::from([("m1".to_owned(), member("u1"))]),
        );
        assert!(cache.reserve_slot(NS, POOL, "r1"));
        assert!(!cache.reserve_slot(NS, POOL, "r1"));
    }

    #[test]
    fn another_revision_or_an_unclaimable_pool_reserves_nothing() {
        let cache = WarmPoolCache::default();
        cache.store(
            NS,
            POOL,
            "r1",
            true,
            HashMap::from([("m1".to_owned(), member("u1"))]),
        );
        assert!(!cache.reserve_slot(NS, POOL, "r2"));
        assert!(!cache.claimable(NS, POOL, "r2"));
        cache.store(NS, POOL, "r1", false, HashMap::new());
        assert!(!cache.reserve_slot(NS, POOL, "r1"));
        assert!(!cache.claimable(NS, POOL, "r1"));
    }

    #[test]
    fn a_consumed_member_is_gone() {
        let cache = WarmPoolCache::default();
        cache.store(
            NS,
            POOL,
            "r1",
            true,
            HashMap::from([("m1".to_owned(), member("u1"))]),
        );
        assert!(cache.member(NS, POOL, "m1").is_some());
        cache.consume(NS, POOL, "m1");
        assert!(cache.member(NS, POOL, "m1").is_none());
        assert!(!cache.reserve_slot(NS, POOL, "r1"));
    }
}
