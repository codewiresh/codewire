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
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use codewire_server_core::pod_identity::{PodIdentityPurpose, VerifiedPodIdentity};

use crate::runtime::MemberFacts;

/// Short TTL for positive `TokenReview` cache entries (capped by token `exp`).
pub(crate) const TOKEN_REVIEW_CACHE_TTL: Duration = Duration::from_secs(12);
/// Short TTL for positive settled Pod metadata cache entries.
pub(crate) const POD_METADATA_CACHE_TTL: Duration = Duration::from_secs(12);
/// Strict upper bound on cached `TokenReview` entries (`O(1)` memory).
pub(crate) const MAX_TOKEN_REVIEW_ENTRIES: usize = 2048;
/// Strict upper bound on cached Pod metadata entries (`O(1)` memory).
pub(crate) const MAX_POD_METADATA_ENTRIES: usize = 2048;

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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PodCoord {
    namespace: String,
    pod_name: String,
    pod_uid: String,
}

#[derive(Default)]
struct CacheInner {
    token_reviews: HashMap<TokenReviewKey, CachedTokenReview>,
    pods: HashMap<(String, String), CachedPodFacts>,
    /// Secondary index mapping `environment_id -> known bound Pod coordinates`
    /// so `invalidate_environment` evicts `TokenReview` entries even if the
    /// corresponding Pod metadata entry was already evicted.
    env_pods: HashMap<String, HashSet<PodCoord>>,
}

/// Shared bounded positive-only attestation cache owned by `KubernetesDriver`.
#[derive(Default)]
pub(crate) struct PodAttestationCache {
    inner: Mutex<CacheInner>,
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

    /// Caches a positive verified `TokenReview` identity, capping TTL at the
    /// token's remaining lifetime and enforcing `MAX_TOKEN_REVIEW_ENTRIES`.
    pub(crate) fn put_token_review(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        identity: VerifiedPodIdentity,
    ) {
        let Some(now_unix) = unix_now() else {
            return;
        };
        self.put_token_review_at(purpose, digest, identity, Instant::now(), now_unix);
    }

    pub(crate) fn put_token_review_at(
        &self,
        purpose: PodIdentityPurpose,
        digest: [u8; 32],
        identity: VerifiedPodIdentity,
        now: Instant,
        now_unix: u64,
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
        self.observe_live_pod_at(namespace, pod_name, facts, Instant::now());
    }

    pub(crate) fn observe_live_pod_at(
        &self,
        namespace: &str,
        pod_name: &str,
        facts: Option<&MemberFacts>,
        now: Instant,
    ) {
        let key = (namespace.to_owned(), pod_name.to_owned());
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match facts {
            Some(facts) if is_cacheable_pod(facts) => {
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
                let removed_uid = inner.pods.remove(&key).and_then(|e| e.facts.uid);
                evict_token_reviews_for_pod(
                    &mut inner.token_reviews,
                    namespace,
                    pod_name,
                    facts.uid.as_deref().or(removed_uid.as_deref()),
                );
            }
            Some(_) => {
                // Running, non-terminating Pod whose identity is not settled
                // (for example an unbound direct warm-pool Pod): never cache
                // Pod metadata, and clear any stale Pod metadata for this name.
                inner.pods.remove(&key);
            }
            None => {
                let removed_uid = inner.pods.remove(&key).and_then(|e| e.facts.uid);
                evict_token_reviews_for_pod(
                    &mut inner.token_reviews,
                    namespace,
                    pod_name,
                    removed_uid.as_deref(),
                );
            }
        }
    }

    /// Immediately evicts all cached `TokenReview` and Pod metadata entries for
    /// `pod_uid` (called on binding release, revocation, or Pod termination).
    pub(crate) fn invalidate_pod_uid(&self, pod_uid: &str) {
        if pod_uid.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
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
        let removed_uid = inner.pods.remove(&key).and_then(|entry| entry.facts.uid);
        evict_token_reviews_for_pod(
            &mut inner.token_reviews,
            namespace,
            pod_name,
            removed_uid.as_deref(),
        );
        inner.env_pods.retain(|_, coords| {
            coords.retain(|coord| !(coord.namespace == namespace && coord.pod_name == pod_name));
            !coords.is_empty()
        });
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
