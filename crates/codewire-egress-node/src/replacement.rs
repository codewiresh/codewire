//! How often one guest VM may start an egress stream (#4000, #8577).
//!
//! Authenticated stream starts are keyed by the VM/Pod's attested identity
//! (`claim_uid` on Metal V2, Pod UID on Kubernetes) rather than TCP peer IP,
//! so sibling VMs multiplexing over a shared host-worker Pod IP have
//! independent start budgets and one noisy VM cannot starve others.
//!
//! Unauthenticated failures (refused tokens) are tracked separately per peer
//! IP so a peer flooding invalid tokens stops reaching orchestration or
//! TokenReview once its failure budget is exhausted. A workload in a guest
//! closing one stream before opening the next does not get round the limit,
//! because every start counts.
//!
//! Which admitted stream a newer one replaces is decided afterwards, by the
//! admitted Pod's UID; each replacement is logged by the caller.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hash};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Stream starts allowed per authenticated VM identity within [`START_WINDOW`].
pub const STARTS_PER_WINDOW: usize = 10;
/// Upper bound for [`starts_per_window_from_env`] so a misconfigured override
/// can never make stream-start admission unbounded.
pub const MAX_STARTS_PER_WINDOW: usize = 1_000;
/// Optional env var raising the per-VM start limit (#8109, #8577). Unset
/// defaults to [`STARTS_PER_WINDOW`] (10).
pub const STARTS_PER_WINDOW_ENV: &str = "CW_EGRESS_STARTS_PER_WINDOW";
pub const START_WINDOW: Duration = Duration::from_secs(60);

/// Reads [`STARTS_PER_WINDOW_ENV`], defaulting to [`STARTS_PER_WINDOW`] and
/// clamping to `STARTS_PER_WINDOW..=MAX_STARTS_PER_WINDOW`.
#[must_use]
pub fn starts_per_window_from_env() -> usize {
    parse_starts_per_window(std::env::var(STARTS_PER_WINDOW_ENV).ok().as_deref())
}

fn parse_starts_per_window(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(STARTS_PER_WINDOW, |v| {
            v.clamp(STARTS_PER_WINDOW, MAX_STARTS_PER_WINDOW)
        })
}

/// Sliding-window rate limiter keyed by `K` over [`START_WINDOW`].
#[derive(Debug)]
pub struct StartLimiter<K = IpAddr> {
    limit: usize,
    recent: HashMap<K, Vec<Instant>>,
}

impl<K: Eq + Hash> Default for StartLimiter<K> {
    fn default() -> Self {
        Self::with_limit(STARTS_PER_WINDOW)
    }
}

impl<K: Eq + Hash> StartLimiter<K> {
    #[must_use]
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            recent: HashMap::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        self.recent.retain(|_, starts| {
            starts.retain(|at| now.saturating_duration_since(*at) < START_WINDOW);
            !starts.is_empty()
        });
    }

    /// Records a start for `key` and says whether it may go on. Keys with no
    /// start inside the window are forgotten, so the map holds only keys that
    /// streamed recently.
    pub fn allow(&mut self, key: K, now: Instant) -> bool {
        self.prune(now);
        let starts = self.recent.entry(key).or_default();
        if starts.len() >= self.limit {
            return false;
        }
        starts.push(now);
        true
    }

    /// Reports whether `key` has already exhausted its window without
    /// recording a new start.
    pub fn is_limited(&mut self, key: &K, now: Instant) -> bool {
        self.prune(now);
        self.recent
            .get(key)
            .is_some_and(|starts| starts.len() >= self.limit)
    }

    /// Records an event for `key` up to `self.limit` within the window.
    pub fn record(&mut self, key: K, now: Instant) {
        self.prune(now);
        let starts = self.recent.entry(key).or_default();
        if starts.len() < self.limit {
            starts.push(now);
        }
    }

    /// Whether `key` currently has any entry inside the window.
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.recent.contains_key(key)
    }
}

/// Keyed per-process fingerprint of a guest token, used only to fast-reject
/// retries from an already-limited VM without storing raw tokens in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TokenFingerprint([u64; 2]);

/// Combines per-VM authenticated start limiting with per-peer unauthenticated
/// failure limiting (#8577).
///
/// The token-to-VM map is used solely to deny retries from a VM that has
/// already exhausted its window; it never admits a stream without
/// orchestration/attestation.
#[derive(Debug)]
pub struct AdmissionLimiter<V> {
    vm_starts: StartLimiter<V>,
    unauth_failures: StartLimiter<IpAddr>,
    token_to_vm: HashMap<TokenFingerprint, V>,
    hashers: [RandomState; 2],
}

impl<V: Clone + Eq + Hash> Default for AdmissionLimiter<V> {
    fn default() -> Self {
        Self::with_limit(STARTS_PER_WINDOW)
    }
}

impl<V: Clone + Eq + Hash> AdmissionLimiter<V> {
    #[must_use]
    pub fn with_limit(limit: usize) -> Self {
        Self {
            vm_starts: StartLimiter::with_limit(limit),
            unauth_failures: StartLimiter::with_limit(limit),
            token_to_vm: HashMap::new(),
            hashers: [RandomState::new(), RandomState::new()],
        }
    }

    fn fingerprint(&self, token: &str) -> TokenFingerprint {
        TokenFingerprint([
            self.hashers[0].hash_one(token),
            self.hashers[1].hash_one(token),
        ])
    }

    fn prune_tokens(&mut self, now: Instant) {
        self.vm_starts.prune(now);
        self.token_to_vm
            .retain(|_, vm| self.vm_starts.contains_key(vm));
    }

    /// Fast pre-authentication check: rejects retries for a token whose
    /// previously authenticated VM is already over its per-VM limit, or an
    /// unseen token from a peer that has exhausted its unauthenticated failure
    /// budget. Never admits on its own.
    pub fn pre_admit_allow(&mut self, peer: IpAddr, token: &str, now: Instant) -> bool {
        self.prune_tokens(now);
        let fp = self.fingerprint(token);
        if let Some(vm) = self.token_to_vm.get(&fp) {
            return !self.vm_starts.is_limited(vm, now);
        }
        !self.unauth_failures.is_limited(&peer, now)
    }

    /// Records an authenticated start for `vm` and returns whether it is
    /// within the per-VM window.
    pub fn allow_authenticated(&mut self, vm: V, token: &str, now: Instant) -> bool {
        let allowed = self.vm_starts.allow(vm.clone(), now);
        self.token_to_vm
            .retain(|_, existing| self.vm_starts.contains_key(existing));
        self.token_to_vm.insert(self.fingerprint(token), vm);
        allowed
    }

    /// Records a refused/unauthenticated admission attempt for `peer` and
    /// clears any stale token-to-VM mapping for `token`.
    pub fn record_unauthenticated_failure(&mut self, peer: IpAddr, token: &str, now: Instant) {
        self.token_to_vm.remove(&self.fingerprint(token));
        self.unauth_failures.record(peer, now);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn peer(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 92, 4, last))
    }

    #[test]
    fn every_start_counts_so_closing_first_does_not_get_round_the_limit() {
        let mut limiter = StartLimiter::default();
        let now = Instant::now();
        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.allow(peer(7), now));
        }
        assert!(!limiter.allow(peer(7), now));
        assert!(limiter.allow(peer(8), now), "per key");
    }

    #[test]
    fn a_limited_peer_starts_again_once_the_window_passes() {
        let mut limiter = StartLimiter::default();
        let now = Instant::now();
        for _ in 0..STARTS_PER_WINDOW {
            limiter.allow(peer(7), now);
        }
        assert!(!limiter.allow(peer(7), now + START_WINDOW - Duration::from_secs(1)));
        assert!(limiter.allow(peer(7), now + START_WINDOW));
    }

    #[test]
    fn quiet_peers_are_forgotten_and_a_busy_one_stays_limited() {
        let mut limiter = StartLimiter::default();
        let now = Instant::now();
        limiter.allow(peer(1), now);
        let busy = now + START_WINDOW;
        for _ in 0..STARTS_PER_WINDOW {
            limiter.allow(peer(2), busy);
        }
        assert!(!limiter.allow(peer(2), busy));
        assert!(!limiter.recent.contains_key(&peer(1)));
        assert!(limiter.recent.contains_key(&peer(2)));
    }

    #[test]
    fn custom_limit_and_env_parsing_are_bounded() {
        assert_eq!(parse_starts_per_window(None), STARTS_PER_WINDOW);
        assert_eq!(parse_starts_per_window(Some("invalid")), STARTS_PER_WINDOW);
        assert_eq!(parse_starts_per_window(Some("1")), STARTS_PER_WINDOW);
        assert_eq!(parse_starts_per_window(Some("300")), 300);
        assert_eq!(
            parse_starts_per_window(Some("999999")),
            MAX_STARTS_PER_WINDOW
        );

        let mut limiter = StartLimiter::with_limit(25);
        let now = Instant::now();
        for _ in 0..25 {
            assert!(limiter.allow(peer(9), now));
        }
        assert!(!limiter.allow(peer(9), now));
    }

    #[test]
    fn admission_limiter_isolates_sibling_vms_sharing_one_peer_ip() {
        let mut limiter = AdmissionLimiter::<&str>::default();
        let shared_peer = peer(42);
        let now = Instant::now();

        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a", now));
            assert!(limiter.allow_authenticated("vm-a", "tok-vm-a", now));
        }
        // VM A is now limited both pre-admit (same token) and post-admit
        // (rotated token for the same VM identity).
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-a", now));
        assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a-rotated", now));
        assert!(!limiter.allow_authenticated("vm-a", "tok-vm-a-rotated", now));
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-a-rotated", now));

        // Sibling VM B on the exact same peer IP has its own independent window.
        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-b", now));
            assert!(limiter.allow_authenticated("vm-b", "tok-vm-b", now));
        }
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-b", now));

        // After the window elapses, both VMs recover and stale token entries
        // are pruned.
        let later = now + START_WINDOW;
        assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a", later));
        assert!(limiter.token_to_vm.is_empty());
        assert!(limiter.allow_authenticated("vm-a", "tok-vm-a", later));
    }

    #[test]
    fn admission_limiter_throttles_unauthenticated_flood_from_a_peer() {
        let mut limiter = AdmissionLimiter::<&str>::default();
        let noisy_peer = peer(77);
        let now = Instant::now();

        for idx in 0..STARTS_PER_WINDOW {
            let tok = format!("bad-token-{idx}");
            assert!(limiter.pre_admit_allow(noisy_peer, &tok, now));
            limiter.record_unauthenticated_failure(noisy_peer, &tok, now);
        }
        assert!(!limiter.pre_admit_allow(noisy_peer, "bad-token-next", now));
        // Another peer IP is unaffected.
        assert!(limiter.pre_admit_allow(peer(78), "bad-token-next", now));
        // Once the window elapses, the peer can attempt admission again.
        assert!(limiter.pre_admit_allow(noisy_peer, "bad-token-next", now + START_WINDOW));
    }
}
