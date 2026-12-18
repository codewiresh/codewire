//! Bounded per-Sandbox outbound UDP NAT/conntrack flow table and packet/byte
//! rate limiter (SPEC "Networking and egress", journey `opt-in-outbound-udp` in
//! `docs/journeys/network-and-egress.md`).
//!
//! Pure monotonic-clock state machine with no socket I/O, so `cw-egress` /
//! `codewire-egress-worker` can bound concurrent UDP flows, expire idle
//! mappings, enforce packet and byte rate limits against UDP amplification/DDoS
//! abuse, and drop unsolicited inbound datagrams deterministically.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::Duration;

/// Default maximum concurrent tracked UDP flows per Sandbox.
pub const DEFAULT_MAX_UDP_FLOWS: usize = 256;
/// Default idle expiry for tracked UDP NAT/conntrack entries.
pub const DEFAULT_UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default sustained outbound UDP packet rate per Sandbox.
pub const DEFAULT_UDP_MAX_PACKETS_PER_SEC: u64 = 500;
/// Default outbound UDP packet burst capacity per Sandbox.
pub const DEFAULT_UDP_PACKET_BURST: u64 = 100;
/// Default sustained outbound UDP byte rate per Sandbox (1 MB/s).
pub const DEFAULT_UDP_MAX_BYTES_PER_SEC: u64 = 1_000_000;
/// Default outbound UDP byte burst capacity per Sandbox (256 KiB).
pub const DEFAULT_UDP_BYTE_BURST: u64 = 256 * 1024;

/// Per-Sandbox bounds for tracked outbound workload UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpFlowLimits {
    pub max_flows: usize,
    pub idle_timeout: Duration,
    pub max_packets_per_sec: u64,
    pub packet_burst: u64,
    pub max_bytes_per_sec: u64,
    pub byte_burst: u64,
}

impl Default for UdpFlowLimits {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_UDP_FLOWS,
            idle_timeout: DEFAULT_UDP_FLOW_IDLE_TIMEOUT,
            max_packets_per_sec: DEFAULT_UDP_MAX_PACKETS_PER_SEC,
            packet_burst: DEFAULT_UDP_PACKET_BURST,
            max_bytes_per_sec: DEFAULT_UDP_MAX_BYTES_PER_SEC,
            byte_burst: DEFAULT_UDP_BYTE_BURST,
        }
    }
}

/// Identifies one guest-to-remote UDP flow within a single Sandbox session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub guest_port: u16,
    pub remote: SocketAddrV4,
}

/// Why a UDP datagram was dropped by the per-Sandbox flow tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpFlowDropReason {
    /// Concurrent flow table is full after evicting idle-expired entries.
    FlowTableFull,
    /// Outbound packet rate limit exceeded.
    PacketRateLimited,
    /// Outbound byte rate limit exceeded.
    ByteRateLimited,
    /// Inbound datagram did not match an active, non-expired outbound flow.
    UntrackedInbound,
}

/// Outcome of admitting one outbound guest UDP datagram into the flow table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpOutboundDecision {
    /// Matched an existing active flow; rate limits passed and idle timer refreshed.
    ExistingFlow,
    /// Created a new flow entry; rate limits passed.
    NewFlow,
    /// Datagram was dropped due to flow capacity or rate limits.
    Dropped(UdpFlowDropReason),
}

/// Snapshot counters for observability and testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpFlowStats {
    pub active_flows: usize,
    pub dropped_table_full: u64,
    pub dropped_packet_rate: u64,
    pub dropped_byte_rate: u64,
    pub dropped_untracked_inbound: u64,
}

#[derive(Clone, Copy, Debug)]
struct UdpFlowEntry {
    last_activity: Duration,
}

#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    rate_per_sec: u64,
    capacity: u64,
    tokens: u64,
    remainder_millis: u128,
    last_refill: Duration,
}

impl TokenBucket {
    fn new(rate_per_sec: u64, capacity: u64, now: Duration) -> Self {
        Self {
            rate_per_sec,
            capacity,
            tokens: capacity,
            remainder_millis: 0,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let elapsed_ms = now.saturating_sub(self.last_refill).as_millis();
        if elapsed_ms == 0 {
            return;
        }
        self.last_refill = now;
        if self.rate_per_sec == 0 || self.tokens >= self.capacity {
            self.remainder_millis = 0;
            return;
        }
        let numerator = elapsed_ms
            .saturating_mul(u128::from(self.rate_per_sec))
            .saturating_add(self.remainder_millis);
        let added = u64::try_from(numerator / 1_000).unwrap_or(u64::MAX);
        self.remainder_millis = numerator % 1_000;
        self.tokens = self.tokens.saturating_add(added).min(self.capacity);
        if self.tokens == self.capacity {
            self.remainder_millis = 0;
        }
    }

    fn has_at_least(&self, cost: u64) -> bool {
        self.tokens >= cost
    }

    fn consume(&mut self, cost: u64) {
        self.tokens = self.tokens.saturating_sub(cost);
    }
}

/// Bounded per-Sandbox UDP NAT/conntrack table and outbound rate limiter.
pub struct UdpFlowTable {
    limits: UdpFlowLimits,
    flows: HashMap<UdpFlowKey, UdpFlowEntry>,
    packets: TokenBucket,
    bytes: TokenBucket,
    dropped_table_full: u64,
    dropped_packet_rate: u64,
    dropped_byte_rate: u64,
    dropped_untracked_inbound: u64,
}

impl UdpFlowTable {
    pub fn new(limits: UdpFlowLimits, now: Duration) -> Self {
        Self {
            limits,
            flows: HashMap::new(),
            packets: TokenBucket::new(limits.max_packets_per_sec, limits.packet_burst, now),
            bytes: TokenBucket::new(limits.max_bytes_per_sec, limits.byte_burst, now),
            dropped_table_full: 0,
            dropped_packet_rate: 0,
            dropped_byte_rate: 0,
            dropped_untracked_inbound: 0,
        }
    }

    pub fn limits(&self) -> UdpFlowLimits {
        self.limits
    }

    /// Admit one outbound UDP datagram from the guest for `key` with
    /// `payload_bytes` payload length at monotonic timestamp `now`.
    pub fn admit_outbound(
        &mut self,
        key: UdpFlowKey,
        payload_bytes: usize,
        now: Duration,
    ) -> UdpOutboundDecision {
        let is_existing = match self.flows.get(&key) {
            Some(entry) if !self.is_expired(entry.last_activity, now) => true,
            Some(_) => {
                self.flows.remove(&key);
                false
            }
            None => false,
        };

        if !is_existing {
            if self.flows.len() >= self.limits.max_flows {
                self.evict_idle(now);
            }
            if self.flows.len() >= self.limits.max_flows {
                self.dropped_table_full = self.dropped_table_full.saturating_add(1);
                return UdpOutboundDecision::Dropped(UdpFlowDropReason::FlowTableFull);
            }
        }

        self.packets.refill(now);
        self.bytes.refill(now);

        let byte_cost = u64::try_from(payload_bytes).unwrap_or(u64::MAX);
        if !self.packets.has_at_least(1) {
            self.dropped_packet_rate = self.dropped_packet_rate.saturating_add(1);
            return UdpOutboundDecision::Dropped(UdpFlowDropReason::PacketRateLimited);
        }
        if !self.bytes.has_at_least(byte_cost) {
            self.dropped_byte_rate = self.dropped_byte_rate.saturating_add(1);
            return UdpOutboundDecision::Dropped(UdpFlowDropReason::ByteRateLimited);
        }

        self.packets.consume(1);
        self.bytes.consume(byte_cost);
        self.flows.insert(key, UdpFlowEntry { last_activity: now });

        if is_existing {
            UdpOutboundDecision::ExistingFlow
        } else {
            UdpOutboundDecision::NewFlow
        }
    }

    /// Match one inbound UDP datagram against the active NAT/conntrack table.
    /// Returns `true` only if `key` is currently tracked and non-expired,
    /// refreshing its idle timestamp. Unsolicited inbound UDP is always dropped.
    pub fn admit_inbound(&mut self, key: UdpFlowKey, now: Duration) -> bool {
        let timeout = self.limits.idle_timeout;
        let Some(entry) = self.flows.get_mut(&key) else {
            self.dropped_untracked_inbound = self.dropped_untracked_inbound.saturating_add(1);
            return false;
        };
        if now.saturating_sub(entry.last_activity) >= timeout {
            self.flows.remove(&key);
            self.dropped_untracked_inbound = self.dropped_untracked_inbound.saturating_add(1);
            return false;
        }
        entry.last_activity = now;
        true
    }

    /// Evict all idle-expired flows at `now`, returning how many were removed.
    pub fn evict_idle(&mut self, now: Duration) -> usize {
        let before = self.flows.len();
        let timeout = self.limits.idle_timeout;
        self.flows
            .retain(|_, entry| now.saturating_sub(entry.last_activity) < timeout);
        before - self.flows.len()
    }

    /// Retain only flows matching `keep` (used to immediately drop flows
    /// invalidated by a live policy or interception update).
    pub fn retain_flows<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&UdpFlowKey) -> bool,
    {
        let before = self.flows.len();
        self.flows.retain(|key, _| keep(key));
        before - self.flows.len()
    }

    pub fn stats(&self) -> UdpFlowStats {
        UdpFlowStats {
            active_flows: self.flows.len(),
            dropped_table_full: self.dropped_table_full,
            dropped_packet_rate: self.dropped_packet_rate,
            dropped_byte_rate: self.dropped_byte_rate,
            dropped_untracked_inbound: self.dropped_untracked_inbound,
        }
    }

    fn is_expired(&self, last_activity: Duration, now: Duration) -> bool {
        now.saturating_sub(last_activity) >= self.limits.idle_timeout
    }
}

#[cfg(test)]
mod tests;
