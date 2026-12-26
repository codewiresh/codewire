//! Request limits applied per orchestration replica, on top of the listener's
//! connection limits (design §3.6):
//!
//! - a peer-IP token bucket for standard Pod and unauthenticated requests,
//!   checked before any TokenReview so a flood is refused with
//!   `resource_exhausted` at no review cost;
//! - for `metal-v2` VMs sharing one `cw-metal-worker` Pod IP, a higher
//!   per-worker-node pre-review cap ([`METAL_PEER_BURST`] /
//!   [`METAL_PEER_REQUESTS_PER_SECOND`]), a per-peer failed-auth bucket
//!   (5-token burst, 1/s) that blocks forged `cwmv2.` floods before
//!   attestation, and a per-verified-VM identity bucket (5-token burst, 1/s)
//!   so concurrent VMs on one worker never starve each other while a single
//!   VM's flood is capped;
//! - at most [`MAX_REVIEWS_IN_FLIGHT`] TokenReviews in flight, where waiting
//!   longer than [`REVIEW_SLOT_WAIT`] for a slot is `unavailable`;
//! - one request in flight per reviewed Pod UID;
//! - at most [`MAX_RELAY_PAIRS`] distinct peer relay pairs per environment,
//!   each counted for [`RELAY_PAIR_LIFETIME`] (#5962).

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hash};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Sustained requests per second from one peer IP.
pub const PEER_REQUESTS_PER_SECOND: f64 = 1.0;
/// Requests one idle peer IP may send at once.
pub const PEER_BURST: f64 = 5.0;
/// Sustained `metal-v2` requests per second from one shared `cw-metal-worker`
/// Pod IP. Individual VMs remain capped at [`PEER_REQUESTS_PER_SECOND`] /
/// [`PEER_BURST`] in `identities`.
pub const METAL_PEER_REQUESTS_PER_SECOND: f64 = 64.0;
/// Burst of `metal-v2` requests from one shared `cw-metal-worker` Pod IP
/// (matches the 256-VM per-worker density ceiling).
pub const METAL_PEER_BURST: f64 = 256.0;
/// Sustained unseen-token auth failures per second tolerated from a verified
/// multi-VM `cw-metal-worker` Pod IP before throttling, so mid-boot teardown
/// churn never locks out healthy VMs while forged-token floods stay capped.
pub const METAL_WORKER_AUTH_FAILURE_REQUESTS_PER_SECOND: f64 = 16.0;
/// Burst of unseen-token auth failures tolerated from a verified multi-VM
/// `cw-metal-worker` Pod IP (matches the 256-VM per-worker density ceiling).
pub const METAL_WORKER_AUTH_FAILURE_BURST: f64 = 256.0;
/// How long verified `(peer, token)` and `(peer, vm_id)` associations stay
/// cached so stale/destroyed VM teardown retries charge only that VM's
/// identity bucket instead of the shared worker IP's failure bucket.
const VERIFIED_METAL_TOKEN_TTL: Duration = Duration::from_secs(3_600);
/// Maximum distinct verified Metal V2 VMs tracked per worker IP.
const MAX_VERIFIED_VMS_PER_PEER: usize = 512;
/// Peer buckets tracked at once. Past this, full (idle) buckets are dropped,
/// and a new peer is refused if every tracked peer is still limited.
pub const MAX_TRACKED_PEERS: usize = 4096;
pub const MAX_REVIEWS_IN_FLIGHT: usize = 128;
pub const REVIEW_SLOT_WAIT: Duration = Duration::from_secs(1);
/// Maximum time an overlapping request for the same reviewed Pod UID waits for
/// the active request to finish before failing closed with `resource_exhausted`
/// (#7140). Serializes concurrent `HostTailnetGuard` and guest daemon binds
/// while preserving strictly one in-flight request per Pod UID.
pub const POD_SLOT_WAIT: Duration = Duration::from_millis(500);
/// Maximum distinct Pod UIDs tracked concurrently in [`PodSlots`].
pub const MAX_TRACKED_PODS: usize = 4096;
/// Distinct disco-key pairs one environment may hold relay slots for.
pub const MAX_RELAY_PAIRS: usize = 32;
/// How long a pair counts: the relay's steady-state lifetime for a slot.
pub const RELAY_PAIR_LIFETIME: Duration = Duration::from_secs(300);
/// Environments whose pairs are tracked before expired ones are swept.
const MAX_TRACKED_RELAY_ENVIRONMENTS: usize = 4096;

/// Keyed per-process fingerprint of a bearer token, used only to distinguish
/// previously-verified stale VM retries from unauthenticated floods without
/// storing raw tokens in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TokenFingerprint([u64; 2]);

struct VerifiedMetalState {
    tokens: HashMap<(IpAddr, TokenFingerprint), (String, Instant)>,
    peer_vms: HashMap<IpAddr, HashMap<String, Instant>>,
    hashers: [RandomState; 2],
}

impl Default for VerifiedMetalState {
    fn default() -> Self {
        Self {
            tokens: HashMap::new(),
            peer_vms: HashMap::new(),
            hashers: [RandomState::new(), RandomState::new()],
        }
    }
}

impl VerifiedMetalState {
    fn fingerprint(&self, token: &str) -> TokenFingerprint {
        TokenFingerprint([
            self.hashers[0].hash_one(token),
            self.hashers[1].hash_one(token),
        ])
    }

    fn prune(&mut self, now: Instant) {
        self.tokens
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < VERIFIED_METAL_TOKEN_TTL);
        self.peer_vms.retain(|_, vms| {
            vms.retain(|_, seen| now.saturating_duration_since(*seen) < VERIFIED_METAL_TOKEN_TTL);
            !vms.is_empty()
        });
    }

    fn is_verified_multi_vm_peer(&self, peer: &IpAddr) -> bool {
        self.peer_vms.get(peer).is_some_and(|vms| vms.len() >= 2)
    }

    fn record_verified(&mut self, peer: IpAddr, vm_id: &str, token: &str, now: Instant) {
        self.prune(now);
        let fp = self.fingerprint(token);
        if !self.tokens.contains_key(&(peer, fp))
            && self.tokens.len() >= MAX_TRACKED_PODS
            && let Some(oldest) = self
                .tokens
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(k, _)| *k)
        {
            self.tokens.remove(&oldest);
        }
        self.tokens.insert((peer, fp), (vm_id.to_owned(), now));

        if !self.peer_vms.contains_key(&peer) && self.peer_vms.len() >= MAX_TRACKED_PEERS {
            return;
        }
        let vms = self.peer_vms.entry(peer).or_default();
        if !vms.contains_key(vm_id)
            && vms.len() >= MAX_VERIFIED_VMS_PER_PEER
            && let Some(oldest_vm) = vms
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(k, _)| k.clone())
        {
            vms.remove(&oldest_vm);
        }
        vms.insert(vm_id.to_owned(), now);
    }
}

/// All request limits of one replica.
pub struct RequestLimits {
    peers: PeerRateLimiter,
    metal_peers: PeerRateLimiter,
    metal_auth_failures: PeerRateLimiter,
    metal_worker_auth_failures: PeerRateLimiter,
    metal_token_failures: RateLimiter<TokenFingerprint>,
    verified_metal: Mutex<VerifiedMetalState>,
    identities: RateLimiter<String>,
    reviews: Arc<Semaphore>,
    pods: PodSlots,
    relay_pairs: RelayPairs,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            peers: PeerRateLimiter::new(PEER_REQUESTS_PER_SECOND, PEER_BURST, MAX_TRACKED_PEERS),
            metal_peers: PeerRateLimiter::new(
                METAL_PEER_REQUESTS_PER_SECOND,
                METAL_PEER_BURST,
                MAX_TRACKED_PEERS,
            ),
            metal_auth_failures: PeerRateLimiter::new(
                PEER_REQUESTS_PER_SECOND,
                PEER_BURST,
                MAX_TRACKED_PEERS,
            ),
            metal_worker_auth_failures: PeerRateLimiter::new(
                METAL_WORKER_AUTH_FAILURE_REQUESTS_PER_SECOND,
                METAL_WORKER_AUTH_FAILURE_BURST,
                MAX_TRACKED_PEERS,
            ),
            metal_token_failures: RateLimiter::new(
                PEER_REQUESTS_PER_SECOND,
                PEER_BURST,
                MAX_TRACKED_PODS,
            ),
            verified_metal: Mutex::new(VerifiedMetalState::default()),
            identities: RateLimiter::new(PEER_REQUESTS_PER_SECOND, PEER_BURST, MAX_TRACKED_PODS),
            reviews: Arc::new(Semaphore::new(MAX_REVIEWS_IN_FLIGHT)),
            pods: PodSlots::default(),
            relay_pairs: RelayPairs::default(),
        }
    }
}

impl RequestLimits {
    pub fn allow_peer(&self, peer: IpAddr) -> bool {
        self.peers.try_take(peer, Instant::now())
    }

    /// Pre-review node-level safety cap for syntactically valid `metal-v2`
    /// requests sharing a `cw-metal-worker` Pod IP.
    pub fn allow_metal_peer(&self, peer: IpAddr) -> bool {
        self.metal_peers.try_take(peer, Instant::now())
    }

    /// Read-only check that `peer` / `raw_token` has not exhausted its failed
    /// `metal-v2` authentication budget, blocking forged-token floods before
    /// attestation without letting stale/destroyed VM teardown retries lock
    /// out healthy sibling VMs on a shared `cw-metal-worker` Pod IP.
    pub fn metal_auth_failures_allow(&self, peer: IpAddr, raw_token: &str) -> bool {
        let now = Instant::now();
        let (fp, known_verified, is_multi_vm) = {
            let mut state = self
                .verified_metal
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.prune(now);
            let fp = state.fingerprint(raw_token);
            let known_verified = state.tokens.contains_key(&(peer, fp));
            let is_multi_vm = state.is_verified_multi_vm_peer(&peer);
            (fp, known_verified, is_multi_vm)
        };
        if known_verified {
            // Previously-verified VM retries are already gated by
            // `identity_would_allow(vm_id)` and must not be blocked by the
            // shared peer's unauthenticated-failure bucket.
            return true;
        }
        if !self.metal_token_failures.would_allow(&fp, now) {
            return false;
        }
        if is_multi_vm {
            self.metal_worker_auth_failures.would_allow(&peer, now)
        } else {
            self.metal_auth_failures.would_allow(&peer, now)
        }
    }

    /// Records a cryptographically verified `(peer, vm_id, raw_token)` after
    /// `attest_checked` confirms both token attestation and `peer_is_pod`.
    pub fn record_verified_metal_identity(&self, peer: IpAddr, vm_id: &str, raw_token: &str) {
        let now = Instant::now();
        self.verified_metal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record_verified(peer, vm_id, raw_token, now);
    }

    /// Charges the appropriate failed `metal-v2` authentication bucket after a
    /// rejected attestation or peer-IP mismatch.
    ///
    /// Previously-verified `(peer, token)` failures (stale/destroyed VMs
    /// retrying during teardown) charge only that VM's identity bucket so they
    /// never lock out sibling VMs sharing the worker IP.
    pub fn record_metal_auth_failure(&self, peer: IpAddr, raw_token: &str) {
        let now = Instant::now();
        let (fp, verified_vm_id, is_multi_vm) = {
            let mut state = self
                .verified_metal
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.prune(now);
            let fp = state.fingerprint(raw_token);
            let verified_vm_id = state.tokens.get_mut(&(peer, fp)).map(|(vm_id, seen)| {
                *seen = now;
                vm_id.clone()
            });
            let is_multi_vm = state.is_verified_multi_vm_peer(&peer);
            (fp, verified_vm_id, is_multi_vm)
        };
        if let Some(vm_id) = verified_vm_id {
            let _ = self.identities.try_take(vm_id, now);
            return;
        }
        let _ = self.metal_token_failures.try_take(fp, now);
        if is_multi_vm {
            let _ = self.metal_worker_auth_failures.try_take(peer, now);
        } else {
            let _ = self.metal_auth_failures.try_take(peer, now);
        }
    }

    /// Read-only check that a previously verified VM identity still has a
    /// token available, so a flooding VM is rejected before consuming
    /// worker-node budget or attestation slots without letting forged IDs
    /// insert into the map.
    pub fn identity_would_allow(&self, identity_key: &str) -> bool {
        self.identities.would_allow(identity_key, Instant::now())
    }

    /// Per-verified-VM fairness bucket for `metal-v2` sandboxes sharing a
    /// worker Pod IP.
    pub fn allow_identity(&self, identity_key: &str) -> bool {
        self.identities
            .try_take(identity_key.to_owned(), Instant::now())
    }

    /// A TokenReview slot, or `None` when none frees within the wait.
    pub async fn review_slot(&self) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(REVIEW_SLOT_WAIT, self.reviews.clone().acquire_owned())
            .await
            .ok()?
            .ok()
    }

    /// The only in-flight request for this reviewed Pod UID, waiting up to
    /// [`POD_SLOT_WAIT`] if another request for the same Pod is finishing, or
    /// `None` when the wait expires or tracked-Pod capacity is full.
    pub async fn pod_slot(&self, pod_uid: &str) -> Option<PodSlot> {
        self.pods.acquire(pod_uid).await
    }

    /// Counts `pair` against `environment`'s relay pairs: true when it is
    /// already counted or fits under [`MAX_RELAY_PAIRS`].
    pub fn take_relay_pair(&self, environment: &str, pair: [&str; 2]) -> bool {
        self.relay_pairs.try_take(environment, pair, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn with_peer_burst(burst: f64) -> Self {
        Self {
            peers: PeerRateLimiter::new(PEER_REQUESTS_PER_SECOND, burst, MAX_TRACKED_PEERS),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_review_slots(slots: usize) -> Self {
        Self {
            reviews: Arc::new(Semaphore::new(slots)),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_pod_slot_config(wait: Duration, max_pods: usize) -> Self {
        Self {
            pods: PodSlots::new(wait, max_pods),
            ..Self::default()
        }
    }
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// Token bucket per peer IP.
pub type PeerRateLimiter = RateLimiter<IpAddr>;

/// Token bucket per key, tracking a bounded number of keys.
pub struct RateLimiter<K> {
    rate: f64,
    burst: f64,
    max_peers: usize,
    buckets: Mutex<HashMap<K, Bucket>>,
}

impl<K: Hash + Eq> RateLimiter<K> {
    pub fn new(rate: f64, burst: f64, max_peers: usize) -> Self {
        Self {
            rate,
            burst,
            max_peers,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn refill(&self, bucket: &mut Bucket, now: Instant) {
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.updated = now;
    }

    /// Returns `true` when `key` is untracked or has at least one token
    /// available at `now`, without inserting a new entry or spending a token.
    pub fn would_allow<Q>(&self, key: &Q, now: Instant) -> bool
    where
        K: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(bucket) = buckets.get_mut(key) else {
            return true;
        };
        self.refill(bucket, now);
        bucket.tokens >= 1.0
    }

    pub fn try_take(&self, peer: K, now: Instant) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !buckets.contains_key(&peer) && buckets.len() >= self.max_peers {
            // A full bucket carries no state a fresh one would not.
            buckets.retain(|_, bucket| {
                self.refill(bucket, now);
                bucket.tokens < self.burst
            });
            if buckets.len() >= self.max_peers {
                return false;
            }
        }
        let bucket = buckets.entry(peer).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
        });
        self.refill(bucket, now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The peer relay pairs each environment holds, with when each stops
/// counting. A pair is unordered, as the relay keys it.
#[derive(Default)]
struct RelayPairs(Mutex<HashMap<String, HashMap<[String; 2], Instant>>>);

impl RelayPairs {
    fn try_take(&self, environment: &str, pair: [&str; 2], now: Instant) -> bool {
        let mut pair = pair.map(str::to_owned);
        pair.sort();
        let mut environments = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !environments.contains_key(environment)
            && environments.len() >= MAX_TRACKED_RELAY_ENVIRONMENTS
        {
            environments.retain(|_, pairs| {
                pairs.retain(|_, until| *until > now);
                !pairs.is_empty()
            });
        }
        let pairs = environments.entry(environment.to_owned()).or_default();
        pairs.retain(|_, until| *until > now);
        if !pairs.contains_key(&pair) && pairs.len() >= MAX_RELAY_PAIRS {
            return false;
        }
        pairs.insert(pair, now + RELAY_PAIR_LIFETIME);
        true
    }
}

#[derive(Clone)]
struct PodSlots {
    entries: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    wait: Duration,
    max_pods: usize,
}

impl Default for PodSlots {
    fn default() -> Self {
        Self::new(POD_SLOT_WAIT, MAX_TRACKED_PODS)
    }
}

impl PodSlots {
    fn new(wait: Duration, max_pods: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            wait,
            max_pods,
        }
    }

    async fn acquire(&self, pod_uid: &str) -> Option<PodSlot> {
        let semaphore = {
            let mut pods = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = pods.get(pod_uid) {
                Arc::clone(existing)
            } else {
                if pods.len() >= self.max_pods {
                    pods.retain(|_, sem| {
                        !(Arc::strong_count(sem) == 1 && sem.available_permits() == 1)
                    });
                    if pods.len() >= self.max_pods {
                        return None;
                    }
                }
                let sem = Arc::new(Semaphore::new(1));
                pods.insert(pod_uid.to_owned(), Arc::clone(&sem));
                sem
            }
        };
        let guard = PodSlotEntryGuard {
            pods: self.clone(),
            pod_uid: pod_uid.to_owned(),
            semaphore,
        };
        if let Ok(permit) = Arc::clone(&guard.semaphore).try_acquire_owned() {
            return Some(PodSlot {
                _permit: permit,
                _guard: guard,
            });
        }
        let permit = tokio::time::timeout(self.wait, Arc::clone(&guard.semaphore).acquire_owned())
            .await
            .ok()?
            .ok()?;
        Some(PodSlot {
            _permit: permit,
            _guard: guard,
        })
    }

    fn cleanup_if_idle(&self, pod_uid: &str, semaphore: &Arc<Semaphore>) {
        let mut pods = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = pods.get(pod_uid)
            && Arc::ptr_eq(entry, semaphore)
            && Arc::strong_count(entry) == 2
            && entry.available_permits() == 1
        {
            pods.remove(pod_uid);
        }
    }

    #[cfg(test)]
    fn tracked_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

struct PodSlotEntryGuard {
    pods: PodSlots,
    pod_uid: String,
    semaphore: Arc<Semaphore>,
}

impl Drop for PodSlotEntryGuard {
    fn drop(&mut self) {
        self.pods.cleanup_if_idle(&self.pod_uid, &self.semaphore);
    }
}

/// Held for the life of one request; releases the Pod UID's permit on drop.
/// Field declaration order drops `_permit` before `_guard`, waking any waiter
/// before checking whether the map entry is idle.
pub struct PodSlot {
    _permit: OwnedSemaphorePermit,
    _guard: PodSlotEntryGuard,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));

    /// #5962: an environment holds at most 32 distinct pairs at once. A pair
    /// it already holds is free, in either order, and another environment
    /// has its own 32. A pair counts for 300 s.
    #[test]
    fn relay_pairs_cap_each_environment() {
        let pairs = RelayPairs::default();
        let start = Instant::now();
        let keys: Vec<String> = (0..=MAX_RELAY_PAIRS).map(|n| format!("peer-{n}")).collect();
        for key in &keys[..MAX_RELAY_PAIRS] {
            assert!(pairs.try_take("env-a", ["own", key], start));
        }
        let extra = keys[MAX_RELAY_PAIRS].as_str();
        assert!(!pairs.try_take("env-a", ["own", extra], start));
        assert!(pairs.try_take("env-a", [keys[0].as_str(), "own"], start));
        assert!(pairs.try_take("env-b", ["own", extra], start));

        let later = start + RELAY_PAIR_LIFETIME;
        assert!(pairs.try_take("env-a", ["own", extra], later));
    }

    #[test]
    fn peer_bucket_allows_the_burst_then_one_per_second() {
        let limiter = PeerRateLimiter::new(1.0, 5.0, 16);
        let start = Instant::now();
        for _ in 0..5 {
            assert!(limiter.try_take(PEER, start));
        }
        assert!(!limiter.try_take(PEER, start));
        assert!(!limiter.try_take(PEER, start + Duration::from_millis(900)));
        assert!(limiter.try_take(PEER, start + Duration::from_millis(1000)));
        assert!(!limiter.try_take(PEER, start + Duration::from_millis(1100)));
        // Another peer has its own bucket.
        assert!(limiter.try_take(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)), start));
        // Refill never exceeds the burst.
        let later = start + Duration::from_secs(60);
        for _ in 0..5 {
            assert!(limiter.try_take(PEER, later));
        }
        assert!(!limiter.try_take(PEER, later));
    }

    #[test]
    fn tracked_peers_are_bounded_and_idle_buckets_are_dropped() {
        let limiter = PeerRateLimiter::new(1.0, 2.0, 2);
        let start = Instant::now();
        let peer = |last| IpAddr::V4(Ipv4Addr::new(10, 0, 1, last));
        assert!(limiter.try_take(peer(1), start));
        assert!(limiter.try_take(peer(2), start));
        // Both tracked peers are still limited: a third is refused, not
        // given a fresh bucket that would reset the others.
        assert!(!limiter.try_take(peer(3), start));
        // Once the tracked peers have refilled, their buckets are dropped.
        assert!(limiter.try_take(peer(3), start + Duration::from_secs(5)));
        assert!(limiter.buckets.lock().unwrap().len() <= 2);
    }

    #[test]
    fn would_allow_is_read_only_and_tracks_exhaustion_and_refill() {
        let limiter = RateLimiter::<String>::new(1.0, 2.0, 4);
        let start = Instant::now();
        assert!(limiter.would_allow("untracked-vm", start));
        assert_eq!(limiter.buckets.lock().unwrap().len(), 0);

        assert!(limiter.try_take("vm-a".to_owned(), start));
        assert!(limiter.would_allow("vm-a", start));
        assert!(limiter.try_take("vm-a".to_owned(), start));
        assert!(!limiter.would_allow("vm-a", start));
        assert!(!limiter.would_allow("vm-a", start + Duration::from_millis(900)));
        assert!(limiter.would_allow("vm-a", start + Duration::from_millis(1000)));
        // Sibling identity remains unaffected.
        assert!(limiter.would_allow("vm-b", start));
        assert_eq!(limiter.buckets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn one_request_in_flight_per_pod_waits_bounded_and_serializes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let limits = Arc::new(RequestLimits::with_pod_slot_config(
            Duration::from_millis(80),
            16,
        ));
        let pod_a = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
        let pod_b = "a1560db3-8899-40c9-b521-500f223b04fb";

        // Overlapping request on the same Pod waits and acquires once the first drops.
        let first = limits.pod_slot(pod_a).await.unwrap();
        // Another Pod UID acquires immediately without waiting on pod_a.
        let other = limits.pod_slot(pod_b).await.unwrap();
        drop(other);

        let limits_waiter = Arc::clone(&limits);
        let waiter = tokio::spawn(async move { limits_waiter.pod_slot(pod_a).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !waiter.is_finished(),
            "second request must wait while first holds slot"
        );
        drop(first);
        let second = waiter.await.unwrap();
        assert!(
            second.is_some(),
            "waiting request must acquire once first drops"
        );
        drop(second);
        assert_eq!(
            limits.pods.tracked_count(),
            0,
            "uncontended entries must be removed on drop"
        );

        // Held past wait timeout fails closed with None and cleans up after holder drops.
        let held = limits.pod_slot(pod_a).await.unwrap();
        let started = Instant::now();
        assert!(limits.pod_slot(pod_a).await.is_none());
        assert!(started.elapsed() >= Duration::from_millis(75));
        drop(held);
        assert_eq!(limits.pods.tracked_count(), 0);

        // Strictly at most 1 concurrent in-flight request per Pod UID across racing tasks.
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let limits = Arc::clone(&limits);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            tasks.push(tokio::spawn(async move {
                let _slot = limits
                    .pod_slot(pod_a)
                    .await
                    .expect("serialized acquisition");
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 1);
        assert_eq!(limits.pods.tracked_count(), 0);

        // Tracked-Pod capacity fails closed with None when full.
        let capped = RequestLimits::with_pod_slot_config(Duration::from_millis(50), 2);
        let s1 = capped.pod_slot(pod_a).await.unwrap();
        let s2 = capped.pod_slot(pod_b).await.unwrap();
        assert!(
            capped
                .pod_slot("3c6b9a0f-6d0b-4a51-9f31-1c9d49d2a1b4")
                .await
                .is_none()
        );
        drop(s1);
        assert!(
            capped
                .pod_slot("3c6b9a0f-6d0b-4a51-9f31-1c9d49d2a1b4")
                .await
                .is_some()
        );
        drop(s2);
    }

    #[tokio::test]
    async fn review_slots_are_bounded_and_waiting_is_capped() {
        let limits = RequestLimits::with_review_slots(1);
        let held = limits.review_slot().await.unwrap();
        let started = Instant::now();
        assert!(limits.review_slot().await.is_none());
        assert!(started.elapsed() >= REVIEW_SLOT_WAIT);
        drop(held);
        assert!(limits.review_slot().await.is_some());
    }

    #[test]
    fn metal_worker_256_vm_churn_never_self_dos_while_unauth_flood_is_capped() {
        let limits = RequestLimits::default();
        let worker_ip = IpAddr::V4(Ipv4Addr::new(10, 92, 4, 198));
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(10, 92, 4, 99));

        // 256 VMs authenticate on the shared cw-metal-worker Pod IP.
        for idx in 0..256usize {
            let vm_id = format!("sandbox-metal-{idx:03}");
            let tok = format!("cwmv2.daemon.{vm_id}.secret{idx:03}");
            assert!(limits.metal_auth_failures_allow(worker_ip, &tok));
            assert!(limits.identity_would_allow(&vm_id));
            assert!(limits.allow_metal_peer(worker_ip));
            assert!(limits.allow_identity(&vm_id));
            limits.record_verified_metal_identity(worker_ip, &vm_id, &tok);
        }

        // 100 destroyed VMs each retry 2 times: stale retries charge only their
        // own identity bucket and never exhaust worker_ip's failure bucket.
        for idx in 0..100usize {
            let vm_id = format!("sandbox-metal-{idx:03}");
            let tok = format!("cwmv2.daemon.{vm_id}.secret{idx:03}");
            for _ in 0..2 {
                assert!(limits.metal_auth_failures_allow(worker_ip, &tok));
                assert!(limits.identity_would_allow(&vm_id));
                limits.record_metal_auth_failure(worker_ip, &tok);
            }
        }

        // A single destroyed VM spamming past its 5-token identity burst is
        // rejected by identity_would_allow.
        let spam_vm = "sandbox-metal-000";
        let spam_tok = "cwmv2.daemon.sandbox-metal-000.secret000";
        // Already spent 1 bind + 2 failures = 3; 2 more hits 5.
        for _ in 0..2 {
            limits.record_metal_auth_failure(worker_ip, spam_tok);
        }
        assert!(!limits.identity_would_allow(spam_vm));

        // 40 unseen mid-boot destroyed VMs fail once each: still no lockout.
        for idx in 0..40usize {
            let tok = format!("cwmv2.daemon.unseen-{idx:03}.secret{idx:03}");
            assert!(limits.metal_auth_failures_allow(worker_ip, &tok));
            limits.record_metal_auth_failure(worker_ip, &tok);
        }
        assert!(limits.metal_auth_failures_allow(worker_ip, "cwmv2.daemon.fresh-256.secret256"));

        // External attacker IP flooding forged tokens (or replaying a stolen
        // token from worker_ip) is strictly blocked after 5 failures.
        for idx in 0..5usize {
            let tok = if idx == 0 {
                spam_tok.to_owned()
            } else {
                format!("cwmv2.daemon.forged-{idx}.bad")
            };
            assert!(limits.metal_auth_failures_allow(attacker_ip, &tok));
            limits.record_metal_auth_failure(attacker_ip, &tok);
        }
        assert!(!limits.metal_auth_failures_allow(attacker_ip, "cwmv2.daemon.forged-5.bad"));
    }
}
