//! Short-TTL, bounded, positive-only cache for verified Pod SA `TokenReview`
//! identities and settled Pod metadata (`MemberFacts`), shared across
//! `BindWorkspace` and `EgressService/Admit` during burst wake (#7140).
//!
//! Security invariants:
//! - `TokenReview` entries are keyed strictly by `(PodIdentityPurpose, SHA-256(audience || 0x00 || token))`;
//!   raw bearer tokens are never stored in memory.
//! - Only positive verified outcomes are cached; denials, auth failures,
//!   unavailable errors, missing Pods, terminating Pods, non-Running Pods, and
//!   unbound workspace Pods are never cached.
//! - Every entry has a strictly bounded capacity (`O(1)` memory) and short TTL
//!   (capped by the token's `exp` claim and re-verified against wall-clock time
//!   on every read).
//! - Explicit invalidation on environment delete, Pod teardown, incarnation
//!   removal, label patch, or binding revocation immediately evicts both
//!   `TokenReview` and Pod metadata entries so revoked or terminated Pods fail
//!   closed immediately.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use codewire_server_core::pod_identity::{
    PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity,
};

use crate::runtime::{DirectPodAttestationExpectation, MemberFacts};

mod singleflight;
use singleflight::SingleflightMap;

/// Short TTL for positive `TokenReview` cache entries (capped by token `exp`).
pub(crate) const TOKEN_REVIEW_CACHE_TTL: Duration = Duration::from_secs(12);
/// Short TTL for positive settled Pod metadata cache entries.
pub(crate) const POD_METADATA_CACHE_TTL: Duration = Duration::from_secs(12);
/// Strict upper bound on cached `TokenReview` entries (`O(1)` memory).
pub(crate) const MAX_TOKEN_REVIEW_ENTRIES: usize = 2048;
/// Strict upper bound on cached Pod metadata entries (`O(1)` memory).
pub(crate) const MAX_POD_METADATA_ENTRIES: usize = 2048;
/// Strict upper bound on cached per-node `cw-metal-vmm-holder` Pod IP entries.
pub(crate) const MAX_HOLDER_IP_ENTRIES: usize = 256;
/// Strict upper bound on per-Pod / per-environment invalidation watermarks
/// (`O(1)` memory). If older watermarks are ever evicted under extreme churn,
/// `evicted_floor` forces any older in-flight fetch to fail closed.
pub(crate) const MAX_INVALIDATION_WATERMARKS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TokenReviewKey {
    purpose: PodIdentityPurpose,
    digest: [u8; 32],
}

#[derive(Clone, Debug)]
struct CachedTokenReview {
    identity: VerifiedPodIdentity,
    cached_until: Instant,
}

#[derive(Clone, Debug)]
struct CachedPodFacts {
    facts: MemberFacts,
    cached_until: Instant,
}

#[derive(Clone, Debug)]
struct CachedHolderIps {
    ips: Vec<IpAddr>,
    cached_until: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PodCoord {
    namespace: String,
    pod_name: String,
    pod_uid: String,
}

/// Bounded per-Pod and per-environment invalidation sequence watermarks.
///
/// Each invalidation increments `next_seq` and stamps only the affected
/// Pod name, Pod UID, and/or environment ID. An in-flight cold fetch that
/// started at `start_seq` is rejected only when its own Pod or environment was
/// invalidated at a sequence number `> start_seq` (or when `start_seq <
/// evicted_floor` after bounded capacity eviction), so concurrent deletes of
/// unrelated Pods never defeat caching (#7140).
#[derive(Default)]
struct InvalidationWatermarks {
    next_seq: u64,
    evicted_floor: u64,
    by_pod_name: HashMap<(String, String), u64>,
    by_pod_uid: HashMap<String, u64>,
    by_env_id: HashMap<String, u64>,
}

impl InvalidationWatermarks {
    fn current_seq(&self) -> u64 {
        self.next_seq
    }

    fn advance_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn record_pod_name(&mut self, namespace: &str, pod_name: &str, seq: u64) {
        if namespace.trim().is_empty() || pod_name.trim().is_empty() {
            return;
        }
        let key = (namespace.to_owned(), pod_name.to_owned());
        Self::insert_bounded(&mut self.by_pod_name, &mut self.evicted_floor, key, seq);
    }

    fn record_pod_uid(&mut self, pod_uid: &str, seq: u64) {
        if pod_uid.trim().is_empty() {
            return;
        }
        Self::insert_bounded(
            &mut self.by_pod_uid,
            &mut self.evicted_floor,
            pod_uid.to_owned(),
            seq,
        );
    }

    fn record_env_id(&mut self, env_id: &str, seq: u64) {
        if env_id.trim().is_empty() {
            return;
        }
        Self::insert_bounded(
            &mut self.by_env_id,
            &mut self.evicted_floor,
            env_id.to_owned(),
            seq,
        );
    }

    fn insert_bounded<K: Eq + std::hash::Hash + Clone>(
        map: &mut HashMap<K, u64>,
        evicted_floor: &mut u64,
        key: K,
        seq: u64,
    ) {
        if !map.contains_key(&key)
            && map.len() >= MAX_INVALIDATION_WATERMARKS
            && let Some((oldest_key, oldest_seq)) = map
                .iter()
                .min_by_key(|(_, recorded)| **recorded)
                .map(|(k, recorded)| (k.clone(), *recorded))
        {
            map.remove(&oldest_key);
            *evicted_floor = (*evicted_floor).max(oldest_seq);
        }
        map.insert(key, seq);
    }

    fn is_token_review_invalidated_since(
        &self,
        namespace: &str,
        pod_name: &str,
        pod_uid: &str,
        start_seq: u64,
    ) -> bool {
        if start_seq < self.evicted_floor {
            return true;
        }
        if self
            .by_pod_uid
            .get(pod_uid)
            .is_some_and(|&seq| seq > start_seq)
        {
            return true;
        }
        if !self.by_pod_name.is_empty()
            && self
                .by_pod_name
                .get(&(namespace.to_owned(), pod_name.to_owned()))
                .is_some_and(|&seq| seq > start_seq)
        {
            return true;
        }
        false
    }

    fn is_pod_invalidated_since(
        &self,
        namespace: &str,
        pod_name: &str,
        pod_uid: Option<&str>,
        env_id: Option<&str>,
        start_seq: u64,
    ) -> bool {
        if start_seq < self.evicted_floor {
            return true;
        }
        if pod_uid.is_some_and(|uid| self.by_pod_uid.get(uid).is_some_and(|&seq| seq > start_seq)) {
            return true;
        }
        if env_id.is_some_and(|env| self.by_env_id.get(env).is_some_and(|&seq| seq > start_seq)) {
            return true;
        }
        if !self.by_pod_name.is_empty()
            && self
                .by_pod_name
                .get(&(namespace.to_owned(), pod_name.to_owned()))
                .is_some_and(|&seq| seq > start_seq)
        {
            return true;
        }
        false
    }
}

#[derive(Default)]
struct CacheInner {
    token_reviews: HashMap<TokenReviewKey, CachedTokenReview>,
    pods: HashMap<(String, String), CachedPodFacts>,
    metal_vmm_holder_ips: HashMap<(String, String), CachedHolderIps>,
    holder_invalidation_seq: u64,
    /// Secondary index mapping `environment_id -> known bound Pod coordinates`
    /// so `invalidate_environment` evicts `TokenReview` entries even if the
    /// corresponding Pod metadata entry was already evicted.
    env_pods: HashMap<String, HashSet<PodCoord>>,
    /// Per-Pod and per-environment invalidation watermarks so an in-flight
    /// cold lookup that raced with an invalidation for its own Pod/env never
    /// re-inserts stale state, while unrelated concurrent deletes never block
    /// caching.
    invalidations: InvalidationWatermarks,
}

/// Shared bounded positive-only attestation cache owned by `KubernetesDriver`.
#[derive(Default)]
pub(crate) struct PodAttestationCache {
    inner: Mutex<CacheInner>,
    token_review_flights: SingleflightMap<TokenReviewKey>,
    pod_flights: SingleflightMap<(String, String)>,
    holder_ip_flights: SingleflightMap<(String, String)>,
}

impl PodAttestationCache {
    /// Returns a freshly cached verified identity when within both its short
    /// monotonic TTL and the token's wall-clock `exp`. Never returns an expired
    /// identity.
    pub(crate) fn get_token_review(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
    ) -> Option<VerifiedPodIdentity> {
        let now_unix = unix_now()?;
        self.get_token_review_at(purpose, digest, Instant::now(), now_unix)
    }

    pub(crate) fn get_token_review_at(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        now: Instant,
        now_unix: u64,
    ) -> Option<VerifiedPodIdentity> {
        let key = TokenReviewKey { purpose, digest };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let valid = inner.token_reviews.get(&key).is_some_and(|entry| {
            now < entry.cached_until && entry.identity.expires_at_unix() > now_unix
        });
        if !valid {
            inner.token_reviews.remove(&key);
            return None;
        }
        inner
            .token_reviews
            .get(&key)
            .map(|entry| entry.identity.clone())
    }

    pub(crate) fn invalidation_epoch(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidations
            .current_seq()
    }

    /// Coalesces cold `TokenReview` lookups for the same `(purpose, digest)`
    /// while preserving positive-only caching and invalidation epoch fencing.
    /// Failed or denied reviews are never cached.
    pub(crate) async fn coalesce_token_review<F, Fut>(
        &self,
        purpose: PodIdentityPurpose,
        digest: Option<[u8; 32]>,
        required_namespace: Option<&str>,
        fetch: F,
    ) -> Result<VerifiedPodIdentity, PodIdentityError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<VerifiedPodIdentity, PodIdentityError>>,
    {
        let Some(digest) = digest else {
            return fetch().await;
        };
        if let Some(identity) = self.get_token_review(purpose, digest) {
            return check_required_namespace(identity, required_namespace);
        }
        let key = TokenReviewKey { purpose, digest };
        let flight = self.token_review_flights.acquire(key);
        let _guard = flight.lock().await;
        if let Some(identity) = self.get_token_review(purpose, digest) {
            return check_required_namespace(identity, required_namespace);
        }
        let epoch = self.invalidation_epoch();
        let identity = fetch().await?;
        self.put_token_review_if_epoch(purpose, digest, identity.clone(), epoch);
        Ok(identity)
    }

    /// Coalesces cold `GET Pod` lookups for `(namespace, pod_name)` across
    /// concurrent `attested_pod` and `attested_member` callers. Negative or
    /// failed lookups are never cached; uncacheable / terminating / missing
    /// Pods evict stale entries immediately.
    pub(crate) async fn coalesce_pod_lookup<F, Fut>(
        &self,
        namespace: &str,
        pod_name: &str,
        fetch: F,
    ) -> anyhow::Result<Option<MemberFacts>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Option<MemberFacts>>>,
    {
        if let Some(cached) = self.get_pod(namespace, pod_name) {
            return Ok(Some(cached));
        }
        let flight = self
            .pod_flights
            .acquire((namespace.to_owned(), pod_name.to_owned()));
        let _guard = flight.lock().await;
        if let Some(cached) = self.get_pod(namespace, pod_name) {
            return Ok(Some(cached));
        }
        let epoch = self.invalidation_epoch();
        let live = fetch().await?;
        self.observe_live_pod_if_epoch(namespace, pod_name, live.as_ref(), epoch);
        Ok(live)
    }

    /// Coalesces cold `GET Pod` lookups for a verified Pod identity, verifying
    /// exact Pod UID match on cache hit and evicting stale entries on UID
    /// mismatch.
    pub(crate) async fn coalesce_member_lookup<F, Fut>(
        &self,
        identity: &VerifiedPodIdentity,
        fetch: F,
    ) -> anyhow::Result<Option<MemberFacts>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Option<MemberFacts>>>,
    {
        if let Some(cached) = self.get_member_for_identity(identity) {
            return Ok(Some(cached));
        }
        let flight = self.pod_flights.acquire((
            identity.namespace().to_owned(),
            identity.pod_name().to_owned(),
        ));
        let _guard = flight.lock().await;
        if let Some(cached) = self.get_member_for_identity(identity) {
            return Ok(Some(cached));
        }
        let epoch = self.invalidation_epoch();
        let live = fetch().await?;
        self.observe_live_pod_if_epoch(
            identity.namespace(),
            identity.pod_name(),
            live.as_ref(),
            epoch,
        );
        Ok(live)
    }

    /// Pre-populates Pod metadata directly from `patch_direct_pod_identity`'s
    /// returned Pod object only after strictly verifying namespace, pod name,
    /// Pod UID, Pod IP, running/non-terminating state, spec presence, and
    /// stamped `(environment_id, organization_id, operation_generation)`
    /// labels. On any mismatch, fails closed by evicting the Pod's cached
    /// entries and returns `false`.
    pub(crate) fn observe_patched_direct_pod(
        &self,
        expected: &DirectPodAttestationExpectation<'_>,
        facts: &MemberFacts,
    ) -> bool {
        if !matches_patched_direct_pod(expected, facts) {
            self.invalidate_pod(expected.namespace, expected.pod_name);
            self.invalidate_pod_uid(expected.pod_uid);
            return false;
        }
        self.observe_live_pod(expected.namespace, expected.pod_name, Some(facts));
        true
    }

    pub(crate) fn put_token_review_if_epoch(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        identity: VerifiedPodIdentity,
        expected_epoch: u64,
    ) {
        let Some(now_unix) = unix_now() else {
            return;
        };
        self.put_token_review_at_epoch(
            purpose,
            digest,
            identity,
            Instant::now(),
            now_unix,
            Some(expected_epoch),
        );
    }

    #[cfg(test)]
    pub(crate) fn put_token_review_at(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        identity: VerifiedPodIdentity,
        now: Instant,
        now_unix: u64,
    ) {
        self.put_token_review_at_epoch(purpose, digest, identity, now, now_unix, None);
    }

    fn put_token_review_at_epoch(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        identity: VerifiedPodIdentity,
        now: Instant,
        now_unix: u64,
        expected_epoch: Option<u64>,
    ) {
        if identity.purpose() != purpose {
            return;
        }
        let Some(remaining_secs) = identity
            .expires_at_unix()
            .checked_sub(now_unix)
            .filter(|secs| *secs > 0)
        else {
            return;
        };
        let ttl = TOKEN_REVIEW_CACHE_TTL.min(Duration::from_secs(remaining_secs));
        let Some(cached_until) = now.checked_add(ttl) else {
            return;
        };
        let key = TokenReviewKey { purpose, digest };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if expected_epoch.is_some_and(|start_seq| {
            inner.invalidations.is_token_review_invalidated_since(
                identity.namespace(),
                identity.pod_name(),
                identity.pod_uid(),
                start_seq,
            )
        }) {
            return;
        }
        if !inner.token_reviews.contains_key(&key)
            && inner.token_reviews.len() >= MAX_TOKEN_REVIEW_ENTRIES
        {
            inner.token_reviews.retain(|_, entry| {
                now < entry.cached_until && entry.identity.expires_at_unix() > now_unix
            });
            if inner.token_reviews.len() >= MAX_TOKEN_REVIEW_ENTRIES
                && let Some(oldest_key) = inner
                    .token_reviews
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_until)
                    .map(|(k, _)| *k)
            {
                inner.token_reviews.remove(&oldest_key);
            }
        }
        inner.token_reviews.insert(
            key,
            CachedTokenReview {
                identity,
                cached_until,
            },
        );
    }

    /// Returns a freshly cached settled Pod metadata snapshot for
    /// `(namespace, pod_name)`.
    pub(crate) fn get_pod(&self, namespace: &str, pod_name: &str) -> Option<MemberFacts> {
        self.get_pod_at(namespace, pod_name, Instant::now())
    }

    pub(crate) fn get_pod_at(
        &self,
        namespace: &str,
        pod_name: &str,
        now: Instant,
    ) -> Option<MemberFacts> {
        let key = (namespace.to_owned(), pod_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = inner
            .pods
            .get(&key)
            .is_some_and(|entry| now < entry.cached_until);
        if !fresh {
            inner.pods.remove(&key);
            return None;
        }
        inner.pods.get(&key).map(|entry| entry.facts.clone())
    }

    /// Returns cached Pod metadata for `identity` only when its cached UID
    /// matches `identity.pod_uid()`. On UID mismatch, immediately evicts the
    /// stale entry (and its TokenReviews) so the caller re-reads live.
    pub(crate) fn get_member_for_identity(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> Option<MemberFacts> {
        let now = Instant::now();
        let key = (
            identity.namespace().to_owned(),
            identity.pod_name().to_owned(),
        );
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = inner.pods.get(&key)?;
        if now >= entry.cached_until {
            inner.pods.remove(&key);
            return None;
        }
        if entry.facts.uid.as_deref() != Some(identity.pod_uid()) {
            let stale_uid = entry.facts.uid.clone();
            inner.pods.remove(&key);
            evict_token_reviews_for_pod(
                &mut inner.token_reviews,
                &key.0,
                &key.1,
                stale_uid.as_deref(),
            );
            return None;
        }
        Some(entry.facts.clone())
    }

    /// Reconciles a live Kubernetes `GET Pod` response with the cache:
    /// - Positive, running, non-terminating Pods with settled identity are
    ///   cached (evicting any older UID's TokenReviews if the Pod name was
    ///   recreated with a new UID).
    /// - Missing (`None`), terminating, or non-Running Pods immediately evict
    ///   both Pod metadata and matching `TokenReview` entries.
    /// - Unbound workspace Pods are left uncached without evicting their
    ///   `TokenReview` (warm Pods park on `BindWorkspace` before binding).
    pub(crate) fn observe_live_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        facts: Option<&MemberFacts>,
    ) {
        self.observe_live_pod_at_epoch(namespace, pod_name, facts, Instant::now(), None);
    }

    pub(crate) fn observe_live_pod_if_epoch(
        &self,
        namespace: &str,
        pod_name: &str,
        facts: Option<&MemberFacts>,
        expected_epoch: u64,
    ) {
        self.observe_live_pod_at_epoch(
            namespace,
            pod_name,
            facts,
            Instant::now(),
            Some(expected_epoch),
        );
    }

    #[cfg(test)]
    pub(crate) fn observe_live_pod_at(
        &self,
        namespace: &str,
        pod_name: &str,
        facts: Option<&MemberFacts>,
        now: Instant,
    ) {
        self.observe_live_pod_at_epoch(namespace, pod_name, facts, now, None);
    }

    fn observe_live_pod_at_epoch(
        &self,
        namespace: &str,
        pod_name: &str,
        facts: Option<&MemberFacts>,
        now: Instant,
        expected_epoch: Option<u64>,
    ) {
        let key = (namespace.to_owned(), pod_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match facts {
            Some(facts) if is_cacheable_pod(facts) => {
                let env_id = facts
                    .labels
                    .get(crate::sandbox::LABEL_ENV_ID)
                    .map(String::as_str)
                    .filter(|v| !v.trim().is_empty());
                if expected_epoch.is_some_and(|start_seq| {
                    inner.invalidations.is_pod_invalidated_since(
                        namespace,
                        pod_name,
                        facts.uid.as_deref(),
                        env_id,
                        start_seq,
                    )
                }) {
                    return;
                }
                let old_uid = inner
                    .pods
                    .get(&key)
                    .filter(|prev| prev.facts.uid != facts.uid)
                    .and_then(|prev| prev.facts.uid.clone());
                if let Some(old_uid) = old_uid.as_deref() {
                    evict_token_reviews_for_uid(&mut inner.token_reviews, old_uid);
                }
                if !inner.pods.contains_key(&key) && inner.pods.len() >= MAX_POD_METADATA_ENTRIES {
                    inner.pods.retain(|_, entry| now < entry.cached_until);
                    if inner.pods.len() >= MAX_POD_METADATA_ENTRIES
                        && let Some(oldest_key) = inner
                            .pods
                            .iter()
                            .min_by_key(|(_, entry)| entry.cached_until)
                            .map(|(k, _)| k.clone())
                    {
                        inner.pods.remove(&oldest_key);
                    }
                }
                let Some(cached_until) = now.checked_add(POD_METADATA_CACHE_TTL) else {
                    return;
                };
                if let Some(env_id) = facts
                    .labels
                    .get(crate::sandbox::LABEL_ENV_ID)
                    .map(String::as_str)
                    .filter(|v| !v.trim().is_empty())
                    && let Some(pod_uid) = facts.uid.as_deref().filter(|u| !u.trim().is_empty())
                {
                    if inner.env_pods.len() >= MAX_POD_METADATA_ENTRIES
                        && !inner.env_pods.contains_key(env_id)
                    {
                        prune_env_pods(&mut inner);
                    }
                    if inner.env_pods.len() < MAX_POD_METADATA_ENTRIES
                        || inner.env_pods.contains_key(env_id)
                    {
                        inner
                            .env_pods
                            .entry(env_id.to_owned())
                            .or_default()
                            .insert(PodCoord {
                                namespace: namespace.to_owned(),
                                pod_name: pod_name.to_owned(),
                                pod_uid: pod_uid.to_owned(),
                            });
                    }
                }
                inner.pods.insert(
                    key,
                    CachedPodFacts {
                        facts: facts.clone(),
                        cached_until,
                    },
                );
            }
            Some(facts) if facts.terminating || facts.phase.as_deref() != Some("Running") => {
                let seq = inner.invalidations.advance_seq();
                inner
                    .invalidations
                    .record_pod_name(namespace, pod_name, seq);
                let removed_uid = inner.pods.remove(&key).and_then(|e| e.facts.uid);
                let target_uid = facts.uid.as_deref().or(removed_uid.as_deref());
                if let Some(uid) = target_uid {
                    inner.invalidations.record_pod_uid(uid, seq);
                }
                evict_token_reviews_for_pod(
                    &mut inner.token_reviews,
                    namespace,
                    pod_name,
                    target_uid,
                );
            }
            Some(_) => {
                // Running, non-terminating Pod whose identity is not settled
                // (for example an unbound direct warm-pool Pod): never cache
                // Pod metadata, and clear any stale Pod metadata for this name.
                inner.pods.remove(&key);
            }
            None => {
                let seq = inner.invalidations.advance_seq();
                inner
                    .invalidations
                    .record_pod_name(namespace, pod_name, seq);
                let removed_uid = inner.pods.remove(&key).and_then(|e| e.facts.uid);
                if let Some(uid) = removed_uid.as_deref() {
                    inner.invalidations.record_pod_uid(uid, seq);
                }
                evict_token_reviews_for_pod(
                    &mut inner.token_reviews,
                    namespace,
                    pod_name,
                    removed_uid.as_deref(),
                );
            }
        }
    }

    /// Coalesces `LIST Pod` lookups for `cw-metal-vmm-holder` Pods on
    /// `(server_namespace, node_name)` with short TTL and invalidation epoch
    /// fencing (#8109). Errors are never cached.
    pub(crate) async fn coalesce_metal_vmm_holder_ips<F, Fut>(
        &self,
        server_namespace: &str,
        node_name: &str,
        fetch: F,
    ) -> anyhow::Result<Vec<IpAddr>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Vec<IpAddr>>>,
    {
        if server_namespace.is_empty() || node_name.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(ips) = self.get_metal_vmm_holder_ips(server_namespace, node_name) {
            return Ok(ips);
        }
        let key = (server_namespace.to_owned(), node_name.to_owned());
        let flight = self.holder_ip_flights.acquire(key);
        let _guard = flight.lock().await;
        if let Some(ips) = self.get_metal_vmm_holder_ips(server_namespace, node_name) {
            return Ok(ips);
        }
        let start_seq = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .holder_invalidation_seq;
        let ips = fetch().await?;
        self.observe_live_metal_vmm_holder_ips_if_seq(
            server_namespace,
            node_name,
            &ips,
            Some(start_seq),
        );
        Ok(ips)
    }

    pub(crate) fn observe_live_metal_vmm_holder_ips(
        &self,
        server_namespace: &str,
        node_name: &str,
        ips: &[IpAddr],
    ) {
        self.observe_live_metal_vmm_holder_ips_if_seq(server_namespace, node_name, ips, None);
    }

    fn get_metal_vmm_holder_ips(
        &self,
        server_namespace: &str,
        node_name: &str,
    ) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let key = (server_namespace.to_owned(), node_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let valid = inner
            .metal_vmm_holder_ips
            .get(&key)
            .is_some_and(|entry| now < entry.cached_until);
        if !valid {
            inner.metal_vmm_holder_ips.remove(&key);
            return None;
        }
        inner
            .metal_vmm_holder_ips
            .get(&key)
            .map(|entry| entry.ips.clone())
    }

    fn observe_live_metal_vmm_holder_ips_if_seq(
        &self,
        server_namespace: &str,
        node_name: &str,
        ips: &[IpAddr],
        expected_seq: Option<u64>,
    ) {
        if server_namespace.is_empty() || node_name.is_empty() {
            return;
        }
        let now = Instant::now();
        let key = (server_namespace.to_owned(), node_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if expected_seq.is_some_and(|seq| inner.holder_invalidation_seq != seq) {
            return;
        }
        if !inner.metal_vmm_holder_ips.contains_key(&key)
            && inner.metal_vmm_holder_ips.len() >= MAX_HOLDER_IP_ENTRIES
        {
            inner
                .metal_vmm_holder_ips
                .retain(|_, entry| now < entry.cached_until);
            if inner.metal_vmm_holder_ips.len() >= MAX_HOLDER_IP_ENTRIES
                && let Some(oldest_key) = inner
                    .metal_vmm_holder_ips
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_until)
                    .map(|(k, _)| k.clone())
            {
                inner.metal_vmm_holder_ips.remove(&oldest_key);
            }
        }
        inner.metal_vmm_holder_ips.insert(
            key,
            CachedHolderIps {
                ips: ips.to_vec(),
                cached_until: now + POD_METADATA_CACHE_TTL,
            },
        );
    }

    /// Immediately evicts all cached `TokenReview` and Pod metadata entries for
    /// `pod_uid` (called on binding release, revocation, or Pod termination).
    pub(crate) fn invalidate_pod_uid(&self, pod_uid: &str) {
        if pod_uid.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = inner.invalidations.advance_seq();
        inner.invalidations.record_pod_uid(pod_uid, seq);
        inner.holder_invalidation_seq = inner.holder_invalidation_seq.saturating_add(1);
        inner.metal_vmm_holder_ips.clear();
        evict_token_reviews_for_uid(&mut inner.token_reviews, pod_uid);
        inner
            .pods
            .retain(|_, entry| entry.facts.uid.as_deref() != Some(pod_uid));
        inner.env_pods.retain(|_, coords| {
            coords.retain(|coord| coord.pod_uid != pod_uid);
            !coords.is_empty()
        });
    }

    /// Immediately evicts cached Pod metadata and `TokenReview` entries for
    /// `(namespace, pod_name)` (called on Pod patch, incarnation delete, or
    /// Pod teardown).
    pub(crate) fn invalidate_pod(&self, namespace: &str, pod_name: &str) {
        if namespace.trim().is_empty() || pod_name.trim().is_empty() {
            return;
        }
        let key = (namespace.to_owned(), pod_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = inner.invalidations.advance_seq();
        inner
            .invalidations
            .record_pod_name(namespace, pod_name, seq);
        inner.holder_invalidation_seq = inner.holder_invalidation_seq.saturating_add(1);
        inner.metal_vmm_holder_ips.clear();
        let removed_uid = inner.pods.remove(&key).and_then(|entry| entry.facts.uid);
        if let Some(uid) = removed_uid.as_deref() {
            inner.invalidations.record_pod_uid(uid, seq);
        }
        evict_token_reviews_for_pod(
            &mut inner.token_reviews,
            namespace,
            pod_name,
            removed_uid.as_deref(),
        );
        let mut evicted_uids = Vec::new();
        inner.env_pods.retain(|_, coords| {
            coords.retain(|coord| {
                let matched = coord.namespace == namespace && coord.pod_name == pod_name;
                if matched {
                    evicted_uids.push(coord.pod_uid.clone());
                }
                !matched
            });
            !coords.is_empty()
        });
        for uid in evicted_uids {
            inner.invalidations.record_pod_uid(&uid, seq);
        }
    }

    /// Immediately evicts cached Pod metadata and `TokenReview` entries for
    /// every Pod associated with `environment_id` (optionally scoped to
    /// `namespace`), called on environment delete, teardown, stop, or access
    /// removal.
    pub(crate) fn invalidate_environment(&self, namespace: Option<&str>, environment_id: &str) {
        if environment_id.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = inner.invalidations.advance_seq();
        inner.invalidations.record_env_id(environment_id, seq);
        let mut targets: Vec<PodCoord> = Vec::new();
        if let Some(coords) = inner.env_pods.get_mut(environment_id) {
            let matching: Vec<PodCoord> = coords
                .iter()
                .filter(|c| namespace.is_none_or(|ns| c.namespace == ns))
                .cloned()
                .collect();
            for coord in &matching {
                coords.remove(coord);
            }
            targets.extend(matching);
            if coords.is_empty() {
                inner.env_pods.remove(environment_id);
            }
        }
        let pod_keys: Vec<(String, String)> = inner
            .pods
            .iter()
            .filter(|((ns, _), entry)| {
                namespace.is_none_or(|wanted| ns == wanted)
                    && entry
                        .facts
                        .labels
                        .get(crate::sandbox::LABEL_ENV_ID)
                        .map(String::as_str)
                        == Some(environment_id)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in pod_keys {
            if let Some(entry) = inner.pods.remove(&key) {
                targets.push(PodCoord {
                    namespace: key.0,
                    pod_name: key.1,
                    pod_uid: entry.facts.uid.unwrap_or_default(),
                });
            }
        }
        for target in targets {
            inner
                .invalidations
                .record_pod_name(&target.namespace, &target.pod_name, seq);
            if !target.pod_uid.is_empty() {
                inner.invalidations.record_pod_uid(&target.pod_uid, seq);
            }
            inner
                .pods
                .remove(&(target.namespace.clone(), target.pod_name.clone()));
            let uid = (!target.pod_uid.is_empty()).then_some(target.pod_uid.as_str());
            evict_token_reviews_for_pod(
                &mut inner.token_reviews,
                &target.namespace,
                &target.pod_name,
                uid,
            );
        }
    }
}

fn check_required_namespace(
    identity: VerifiedPodIdentity,
    required_namespace: Option<&str>,
) -> Result<VerifiedPodIdentity, PodIdentityError> {
    if let Some(namespace) = required_namespace
        && (namespace.is_empty() || identity.namespace() != namespace)
    {
        return Err(PodIdentityError::PermissionDenied);
    }
    Ok(identity)
}

fn matches_patched_direct_pod(
    expected: &DirectPodAttestationExpectation<'_>,
    facts: &MemberFacts,
) -> bool {
    if expected.namespace.trim().is_empty()
        || expected.pod_name.trim().is_empty()
        || expected.pod_uid.trim().is_empty()
        || expected.environment_id.trim().is_empty()
        || expected.organization_id.trim().is_empty()
        || expected.operation_generation <= 0
    {
        return false;
    }
    if !facts.has_spec || !is_cacheable_pod(facts) {
        return false;
    }
    if facts.namespace.as_deref() != Some(expected.namespace)
        || facts.name.as_deref() != Some(expected.pod_name)
        || facts.uid.as_deref() != Some(expected.pod_uid)
    {
        return false;
    }
    if !expected.pod_ip.trim().is_empty() && facts.ip != expected.pod_ip {
        return false;
    }
    let expected_gen = expected.operation_generation.to_string();
    facts.labels.get("codewire.sh/type").map(String::as_str) == Some("workspace")
        && facts
            .labels
            .get(crate::sandbox::LABEL_ENV_ID)
            .map(String::as_str)
            == Some(expected.environment_id)
        && facts
            .labels
            .get(crate::sandbox::LABEL_ORG_ID)
            .map(String::as_str)
            == Some(expected.organization_id)
        && facts
            .labels
            .get(crate::sandbox::LABEL_OPERATION_GENERATION)
            .map(String::as_str)
            == Some(expected_gen.as_str())
}

fn is_cacheable_pod(facts: &MemberFacts) -> bool {
    if facts.terminating || !facts.is_running() {
        return false;
    }
    if facts.uid.as_deref().is_none_or(|u| u.trim().is_empty()) {
        return false;
    }
    let is_workspace =
        facts.labels.get("codewire.sh/type").map(String::as_str) == Some("workspace");
    if is_workspace {
        return facts
            .labels
            .get(crate::sandbox::LABEL_ENV_ID)
            .is_some_and(|v| !v.trim().is_empty())
            && !facts.ip.trim().is_empty();
    }
    facts
        .labels
        .get("app.kubernetes.io/component")
        .map(String::as_str)
        == Some("egress")
}

fn evict_token_reviews_for_uid(
    reviews: &mut HashMap<TokenReviewKey, CachedTokenReview>,
    pod_uid: &str,
) {
    reviews.retain(|_, entry| entry.identity.pod_uid() != pod_uid);
}

fn evict_token_reviews_for_pod(
    reviews: &mut HashMap<TokenReviewKey, CachedTokenReview>,
    namespace: &str,
    pod_name: &str,
    pod_uid: Option<&str>,
) {
    reviews.retain(|_, entry| {
        let same_name =
            entry.identity.namespace() == namespace && entry.identity.pod_name() == pod_name;
        let same_uid = pod_uid.is_some_and(|uid| entry.identity.pod_uid() == uid);
        !(same_name || same_uid)
    });
}

fn prune_env_pods(inner: &mut CacheInner) {
    let live_uids: HashSet<&str> = inner
        .token_reviews
        .values()
        .map(|entry| entry.identity.pod_uid())
        .chain(
            inner
                .pods
                .values()
                .filter_map(|entry| entry.facts.uid.as_deref()),
        )
        .collect();
    inner.env_pods.retain(|_, coords| {
        coords.retain(|coord| live_uids.contains(coord.pod_uid.as_str()));
        !coords.is_empty()
    });
}

fn unix_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

#[cfg(test)]
mod tests;
