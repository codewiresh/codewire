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
/// How long a previously-authenticated `(peer, token)` or `(peer, vm)` entry is
/// retained so stale/destroyed VM teardown retries are charged to their own VM
/// bucket rather than locking out a shared multi-VM host worker IP.
const KNOWN_TOKEN_TTL: Duration = Duration::from_secs(3_600);
/// Upper bound on tracked `(peer, token)` entries so memory stays bounded.
const MAX_KNOWN_TOKENS: usize = 4_096;
/// Upper bound on tracked peers in `peer_vms`.
const MAX_TRACKED_PEERS: usize = 4_096;
/// Upper bound on distinct VMs tracked per peer IP.
const MAX_VMS_PER_PEER: usize = 512;
/// Upper bound on tracked unseen-token failure buckets.
const MAX_TRACKED_TOKEN_FAILURES: usize = 4_096;
/// Ceiling on per-window unseen-token failures allowed from a verified
/// multi-VM host worker IP (matches the 256-VM per-worker density ceiling).
const MAX_MULTI_VM_UNAUTH_FAILURES: usize = 256;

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
        self.is_limited_at(key, self.limit, now)
    }

    /// Reports whether `key` has reached `limit` events within the window
    /// without recording a new event.
    pub fn is_limited_at(&mut self, key: &K, limit: usize, now: Instant) -> bool {
        self.prune(now);
        self.recent
            .get(key)
            .is_some_and(|starts| starts.len() >= limit.max(1))
    }

    /// Records an event for `key` up to `self.limit` within the window.
    pub fn record(&mut self, key: K, now: Instant) {
        self.record_up_to(key, self.limit, now);
    }

    /// Records an event for `key` up to `cap` within the window.
    pub fn record_up_to(&mut self, key: K, cap: usize, now: Instant) {
        self.prune(now);
        let cap = cap.max(1);
        let starts = self.recent.entry(key).or_default();
        if starts.len() < cap {
            starts.push(now);
        }
    }

    /// Records an event for `key` up to `cap` when `key` is already tracked or
    /// the map has fewer than `max_keys` active entries.
    fn record_bounded(&mut self, key: K, cap: usize, max_keys: usize, now: Instant) {
        self.prune(now);
        if !self.recent.contains_key(&key) && self.recent.len() >= max_keys {
            return;
        }
        let cap = cap.max(1);
        let starts = self.recent.entry(key).or_default();
        if starts.len() < cap {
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
/// The `(peer, token)` map is used solely to deny retries from a VM that has
/// already exhausted its window and to attribute stale/destroyed VM teardown
/// failures to that VM's own bucket rather than locking out a shared multi-VM
/// host worker IP; it never admits a stream without orchestration/attestation.
#[derive(Debug)]
pub struct AdmissionLimiter<V> {
    limit: usize,
    vm_starts: StartLimiter<V>,
    unauth_failures: StartLimiter<IpAddr>,
    token_failures: StartLimiter<TokenFingerprint>,
    known_tokens: HashMap<(IpAddr, TokenFingerprint), (V, Instant)>,
    peer_vms: HashMap<IpAddr, HashMap<V, Instant>>,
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
        let limit = limit.max(1);
        Self {
            limit,
            vm_starts: StartLimiter::with_limit(limit),
            unauth_failures: StartLimiter::with_limit(limit),
            token_failures: StartLimiter::with_limit(limit),
            known_tokens: HashMap::new(),
            peer_vms: HashMap::new(),
            hashers: [RandomState::new(), RandomState::new()],
        }
    }

    fn fingerprint(&self, token: &str) -> TokenFingerprint {
        TokenFingerprint([
            self.hashers[0].hash_one(token),
            self.hashers[1].hash_one(token),
        ])
    }

    fn prune_state(&mut self, now: Instant) {
        self.vm_starts.prune(now);
        self.known_tokens
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < KNOWN_TOKEN_TTL);
        self.peer_vms.retain(|_, vms| {
            vms.retain(|_, seen| now.saturating_duration_since(*seen) < KNOWN_TOKEN_TTL);
            !vms.is_empty()
        });
    }

    fn unauth_failure_limit_for_peer(&self, peer: &IpAddr) -> usize {
        let active_vms = self.peer_vms.get(peer).map_or(0, HashMap::len);
        if active_vms >= 2 {
            self.limit
                .saturating_mul(active_vms)
                .min(self.limit.max(MAX_MULTI_VM_UNAUTH_FAILURES))
        } else {
            self.limit
        }
    }

    fn remember_known_token(&mut self, peer: IpAddr, fp: TokenFingerprint, vm: V, now: Instant) {
        if !self.known_tokens.contains_key(&(peer, fp))
            && self.known_tokens.len() >= MAX_KNOWN_TOKENS
            && let Some(oldest_key) = self
                .known_tokens
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(k, _)| *k)
        {
            self.known_tokens.remove(&oldest_key);
        }
        self.known_tokens.insert((peer, fp), (vm, now));
    }

    fn remember_peer_vm(&mut self, peer: IpAddr, vm: V, now: Instant) {
        if !self.peer_vms.contains_key(&peer) && self.peer_vms.len() >= MAX_TRACKED_PEERS {
            return;
        }
        let vms = self.peer_vms.entry(peer).or_default();
        if !vms.contains_key(&vm)
            && vms.len() >= MAX_VMS_PER_PEER
            && let Some(oldest_vm) = vms
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(k, _)| k.clone())
        {
            vms.remove(&oldest_vm);
        }
        vms.insert(vm, now);
    }

    /// Fast pre-authentication check: rejects retries for a token whose
    /// previously authenticated VM is already over its per-VM limit, a
    /// repeated unseen/invalid token over its per-token limit, or an unseen
    /// token from a peer that has exhausted its unauthenticated failure
    /// budget. Never admits on its own.
    pub fn pre_admit_allow(&mut self, peer: IpAddr, token: &str, now: Instant) -> bool {
        self.prune_state(now);
        let fp = self.fingerprint(token);
        if let Some((vm, _)) = self.known_tokens.get(&(peer, fp)) {
            return !self.vm_starts.is_limited(vm, now);
        }
        if self.token_failures.is_limited(&fp, now) {
            return false;
        }
        let peer_limit = self.unauth_failure_limit_for_peer(&peer);
        !self.unauth_failures.is_limited_at(&peer, peer_limit, now)
    }

    /// Records an authenticated start for `vm` from `peer` and returns whether
    /// it is within the per-VM window.
    pub fn allow_authenticated(&mut self, peer: IpAddr, vm: V, token: &str, now: Instant) -> bool {
        self.prune_state(now);
        let allowed = self.vm_starts.allow(vm.clone(), now);
        let fp = self.fingerprint(token);
        self.remember_known_token(peer, fp, vm.clone(), now);
        self.remember_peer_vm(peer, vm, now);
        allowed
    }

    /// Records a refused/unauthenticated admission attempt for `peer`.
    ///
    /// If `(peer, token)` was previously authenticated, the failure is
    /// attributed to that VM's own per-VM start window so stale/destroyed VM
    /// teardown retries cannot lock out sibling VMs sharing a host worker IP,
    /// while a single destroyed VM spamming retries is still rate-limited.
    pub fn record_unauthenticated_failure(&mut self, peer: IpAddr, token: &str, now: Instant) {
        self.prune_state(now);
        let fp = self.fingerprint(token);
        if let Some((vm, seen)) = self.known_tokens.get_mut(&(peer, fp)) {
            *seen = now;
            let vm = vm.clone();
            self.vm_starts.record(vm, now);
            return;
        }
        self.token_failures
            .record_bounded(fp, self.limit, MAX_TRACKED_TOKEN_FAILURES, now);
        let peer_limit = self.unauth_failure_limit_for_peer(&peer);
        self.unauth_failures.record_up_to(peer, peer_limit, now);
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
            assert!(limiter.allow_authenticated(shared_peer, "vm-a", "tok-vm-a", now));
        }
        // VM A is now limited both pre-admit (same token) and post-admit
        // (rotated token for the same VM identity).
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-a", now));
        assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a-rotated", now));
        assert!(!limiter.allow_authenticated(shared_peer, "vm-a", "tok-vm-a-rotated", now));
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-a-rotated", now));

        // Sibling VM B on the exact same peer IP has its own independent window.
        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-b", now));
            assert!(limiter.allow_authenticated(shared_peer, "vm-b", "tok-vm-b", now));
        }
        assert!(!limiter.pre_admit_allow(shared_peer, "tok-vm-b", now));

        // After the window elapses, both VMs recover; known_tokens expires
        // after KNOWN_TOKEN_TTL.
        let later = now + START_WINDOW;
        assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a", later));
        assert!(limiter.allow_authenticated(shared_peer, "vm-a", "tok-vm-a", later));
        assert!(limiter.pre_admit_allow(shared_peer, "tok-vm-a", later + KNOWN_TOKEN_TTL));
        assert!(limiter.known_tokens.is_empty());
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

    #[test]
    fn admission_limiter_256_vm_churn_and_stale_denials_never_lock_out_worker_ip() {
        let mut limiter = AdmissionLimiter::<String>::default();
        let worker_ip = peer(198);
        let now = Instant::now();

        // 256 VMs authenticate over the single shared cw-metal-worker Pod IP.
        for idx in 0..256usize {
            let vm = format!("vm-{idx:03}");
            let tok = format!("cwmv2.egress.{vm}.secret{idx:03}");
            assert!(limiter.pre_admit_allow(worker_ip, &tok, now));
            assert!(limiter.allow_authenticated(worker_ip, vm, &tok, now));
        }

        // 100 of those VMs are destroyed and each retries 3 times (300 stale
        // denials > STARTS_PER_WINDOW). None of them may lock out worker_ip.
        for idx in 0..100usize {
            let tok = format!("cwmv2.egress.vm-{idx:03}.secret{idx:03}");
            for _ in 0..3 {
                assert!(limiter.pre_admit_allow(worker_ip, &tok, now));
                limiter.record_unauthenticated_failure(worker_ip, &tok, now);
            }
        }

        // A single destroyed VM spamming retries past STARTS_PER_WINDOW is
        // still strictly rate-limited in pre_admit_allow.
        let spam_tok = "cwmv2.egress.vm-000.secret000";
        // vm-000 already has 1 start + 3 stale retries = 4; 6 more hits 10.
        for _ in 0..6 {
            assert!(limiter.pre_admit_allow(worker_ip, spam_tok, now));
            limiter.record_unauthenticated_failure(worker_ip, spam_tok, now);
        }
        assert!(
            !limiter.pre_admit_allow(worker_ip, spam_tok, now),
            "single destroyed VM spamming retries must be rate-limited"
        );

        // 40 additional VMs destroyed mid-boot (never authenticated before)
        // each fail twice (80 unseen failures): still no worker-wide lockout.
        for idx in 0..40usize {
            let tok = format!("cwmv2.egress.unseen-{idx:03}.secret{idx:03}");
            for _ in 0..2 {
                assert!(limiter.pre_admit_allow(worker_ip, &tok, now));
                limiter.record_unauthenticated_failure(worker_ip, &tok, now);
            }
        }

        // Brand-new valid VMs on the exact same worker IP still admit cleanly
        // with zero 429s.
        for idx in 256..300usize {
            let vm = format!("vm-{idx:03}");
            let tok = format!("cwmv2.egress.{vm}.secret{idx:03}");
            assert!(
                limiter.pre_admit_allow(worker_ip, &tok, now),
                "new VM {vm} must not be locked out by stale/churn denials"
            );
            assert!(limiter.allow_authenticated(worker_ip, vm, &tok, now));
        }
    }

    #[test]
    fn admission_limiter_throttles_stolen_token_replay_and_single_pod_forgeries() {
        let mut limiter = AdmissionLimiter::<String>::default();
        let worker_ip = peer(198);
        let attacker_ip = peer(99);
        let single_pod_ip = peer(11);
        let now = Instant::now();

        // Authenticate a valid VM on worker_ip.
        let valid_tok = "cwmv2.egress.vm-001.secret001";
        assert!(limiter.pre_admit_allow(worker_ip, valid_tok, now));
        assert!(limiter.allow_authenticated(worker_ip, "vm-001".to_owned(), valid_tok, now));

        // Replaying that stolen token from attacker_ip is NOT treated as a
        // previously-authenticated stale VM for attacker_ip; it locks out
        // attacker_ip after STARTS_PER_WINDOW failures.
        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.pre_admit_allow(attacker_ip, valid_tok, now));
            limiter.record_unauthenticated_failure(attacker_ip, valid_tok, now);
        }
        assert!(!limiter.pre_admit_allow(attacker_ip, "cwmv2.egress.other.bad", now));

        // A single-VM K8s Pod (only 1 authenticated VM on its IP) flooding
        // forged tokens stays strictly capped at STARTS_PER_WINDOW (10).
        assert!(limiter.allow_authenticated(single_pod_ip, "pod-a".to_owned(), "tok-pod-a", now));
        for idx in 0..STARTS_PER_WINDOW {
            let tok = format!("forged-{idx}");
            assert!(limiter.pre_admit_allow(single_pod_ip, &tok, now));
            limiter.record_unauthenticated_failure(single_pod_ip, &tok, now);
        }
        assert!(!limiter.pre_admit_allow(single_pod_ip, "forged-next", now));

        // A single unseen token spammed from a multi-VM worker IP is stopped
        // after STARTS_PER_WINDOW retries without locking out sibling VMs.
        assert!(limiter.allow_authenticated(worker_ip, "vm-002".to_owned(), "tok-vm-002", now));
        for _ in 0..STARTS_PER_WINDOW {
            assert!(limiter.pre_admit_allow(worker_ip, "unseen-spam-tok", now));
            limiter.record_unauthenticated_failure(worker_ip, "unseen-spam-tok", now);
        }
        assert!(!limiter.pre_admit_allow(worker_ip, "unseen-spam-tok", now));
        assert!(limiter.pre_admit_allow(worker_ip, "cwmv2.egress.vm-003.fresh", now));
    }
}
