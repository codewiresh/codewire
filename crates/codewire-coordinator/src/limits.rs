//! Per-environment client session caps, bounded queue limits, and inbound
//! `Node` update rate limiting for coordinator sessions.

use std::time::Duration;

use tokio::time::Instant;

/// Default maximum concurrent `PeerKind::Client` sessions one principal may
/// hold against a single environment.
pub(crate) const DEFAULT_MAX_CLIENTS_PER_PRINCIPAL_PER_ENV: usize = 32;

/// Default maximum concurrent `PeerKind::Client` sessions across all
/// principals against a single environment.
pub(crate) const DEFAULT_MAX_CLIENTS_PER_ENV: usize = 128;

/// Default maximum distinct pending peer IDs buffered in one session's
/// coalescing local or remote event queue before disconnecting the slow peer.
pub(crate) const DEFAULT_MAX_PENDING_EVENTS: usize = 256;

/// Default maximum time a session waits for its outbound sink to accept a
/// frame before disconnecting the stalled peer.
pub(crate) const DEFAULT_SINK_SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Default burst of inbound `Node` updates a single session may send before
/// sustained rate limiting engages.
pub(crate) const DEFAULT_NODE_UPDATE_BURST: u32 = 20;

/// Default refill interval for one inbound `Node` update token (5 updates/sec
/// sustained per session).
pub(crate) const DEFAULT_NODE_UPDATE_REFILL_INTERVAL: Duration = Duration::from_millis(200);

/// Resource bounds enforced by a coordinator replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CoordinatorLimits {
    pub(crate) max_clients_per_principal_per_env: usize,
    pub(crate) max_clients_per_env: usize,
    pub(crate) max_pending_events: usize,
    pub(crate) sink_send_timeout: Duration,
    pub(crate) node_update_burst: u32,
    pub(crate) node_update_refill_interval: Duration,
}

impl Default for CoordinatorLimits {
    fn default() -> Self {
        Self {
            max_clients_per_principal_per_env: DEFAULT_MAX_CLIENTS_PER_PRINCIPAL_PER_ENV,
            max_clients_per_env: DEFAULT_MAX_CLIENTS_PER_ENV,
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            sink_send_timeout: DEFAULT_SINK_SEND_TIMEOUT,
            node_update_burst: DEFAULT_NODE_UPDATE_BURST,
            node_update_refill_interval: DEFAULT_NODE_UPDATE_REFILL_INTERVAL,
        }
    }
}

/// Token-bucket rate limiter for one session's inbound `Node` updates.
pub(crate) struct NodeUpdateRateLimiter {
    burst: u32,
    refill_interval: Duration,
    tokens: u32,
    last_refill: Instant,
}

impl NodeUpdateRateLimiter {
    pub(crate) fn new(burst: u32, refill_interval: Duration) -> Self {
        let burst = burst.max(1);
        Self {
            burst,
            refill_interval,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        if let Some(gained) = now
            .saturating_duration_since(self.last_refill)
            .as_nanos()
            .checked_div(self.refill_interval.as_nanos())
            && gained > 0
        {
            let gained_u32 = u32::try_from(gained).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(gained_u32).min(self.burst);
            let advance = self.refill_interval.saturating_mul(gained_u32);
            self.last_refill = self.last_refill.checked_add(advance).unwrap_or(now);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn token_bucket_allows_burst_refills_and_rejects_floods() {
        let mut limiter = NodeUpdateRateLimiter::new(3, Duration::from_millis(200));
        let start = Instant::now();

        assert!(limiter.allow(start));
        assert!(limiter.allow(start));
        assert!(limiter.allow(start));
        assert!(!limiter.allow(start));

        // 199ms is not enough for a refill.
        assert!(!limiter.allow(start + Duration::from_millis(199)));

        // 200ms refills 1 token.
        assert!(limiter.allow(start + Duration::from_millis(200)));
        assert!(!limiter.allow(start + Duration::from_millis(200)));

        // Long idle refills up to burst, never past it.
        let later = start + Duration::from_secs(10);
        for _ in 0..3 {
            assert!(limiter.allow(later));
        }
        assert!(!limiter.allow(later));
    }
}
