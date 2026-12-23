use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::{UdpFlowDropReason, UdpFlowKey, UdpFlowLimits, UdpFlowTable, UdpOutboundDecision};

fn key(guest_port: u16, last_octet: u8, remote_port: u16) -> UdpFlowKey {
    UdpFlowKey {
        guest_port,
        remote: SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, last_octet), remote_port),
    }
}

#[test]
fn bounded_flow_table_enforces_capacity_and_reclaims_idle_flows() {
    let limits = UdpFlowLimits {
        max_flows: 2,
        idle_timeout: Duration::from_secs(30),
        max_packets_per_sec: 100,
        packet_burst: 100,
        max_bytes_per_sec: 100_000,
        byte_burst: 100_000,
        ..UdpFlowLimits::default()
    };
    let mut table = UdpFlowTable::new(limits, Duration::ZERO);

    let flow_a = key(40_000, 1, 3478);
    let flow_b = key(40_001, 2, 3478);
    let flow_c = key(40_002, 3, 3478);

    assert_eq!(
        table.admit_outbound(flow_a, 64, Duration::from_secs(1)),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(
        table.admit_outbound(flow_b, 64, Duration::from_secs(10)),
        UdpOutboundDecision::NewFlow
    );
    // Existing flow continues even when table is full.
    assert_eq!(
        table.admit_outbound(flow_b, 64, Duration::from_secs(15)),
        UdpOutboundDecision::ExistingFlow
    );
    // Third distinct flow is rejected while both flows are active.
    assert_eq!(
        table.admit_outbound(flow_c, 64, Duration::from_secs(20)),
        UdpOutboundDecision::Dropped(UdpFlowDropReason::FlowTableFull)
    );
    assert_eq!(table.stats().dropped_table_full, 1);

    // At t=31s, flow_a has been idle for 30s and is evicted to admit flow_c.
    assert_eq!(
        table.admit_outbound(flow_c, 64, Duration::from_secs(31)),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(table.stats().active_flows, 2);
}

#[test]
fn packet_and_byte_rate_limits_throttle_floods_and_refill() {
    let limits = UdpFlowLimits {
        max_flows: 16,
        idle_timeout: Duration::from_secs(60),
        max_packets_per_sec: 2,
        packet_burst: 2,
        max_bytes_per_sec: 1_000,
        byte_burst: 1_000,
        per_flow_max_packets_per_sec: 100,
        per_flow_packet_burst: 100,
        per_flow_max_bytes_per_sec: 100_000,
        per_flow_byte_burst: 100_000,
    };
    let mut table = UdpFlowTable::new(limits, Duration::ZERO);
    let flow = key(50_000, 10, 51820);

    // First two packets consume the 2-packet burst.
    assert_eq!(
        table.admit_outbound(flow, 100, Duration::ZERO),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(
        table.admit_outbound(flow, 100, Duration::ZERO),
        UdpOutboundDecision::ExistingFlow
    );
    // Third packet in the same instant hits the packet rate limit.
    assert_eq!(
        table.admit_outbound(flow, 100, Duration::ZERO),
        UdpOutboundDecision::Dropped(UdpFlowDropReason::PacketRateLimited)
    );
    assert_eq!(table.stats().dropped_packet_rate, 1);

    // After 500ms at 2 pkt/s, 1 packet token has refilled, but a 900-byte
    // datagram exceeds the remaining 800-byte + 500-byte? Wait: 800 + 500 = 1000
    // (clamped to burst=1000). A 1001-byte datagram exceeds the byte limit.
    assert_eq!(
        table.admit_outbound(flow, 1_001, Duration::from_millis(500)),
        UdpOutboundDecision::Dropped(UdpFlowDropReason::ByteRateLimited)
    );
    assert_eq!(table.stats().dropped_byte_rate, 1);

    // The failed byte-limited send must not have consumed the refilled packet token.
    assert_eq!(
        table.admit_outbound(flow, 500, Duration::from_millis(500)),
        UdpOutboundDecision::ExistingFlow
    );
}

#[test]
fn inbound_conntrack_drops_unsolicited_and_expired_datagrams() {
    let limits = UdpFlowLimits {
        max_flows: 8,
        idle_timeout: Duration::from_secs(10),
        ..UdpFlowLimits::default()
    };
    let mut table = UdpFlowTable::new(limits, Duration::ZERO);
    let flow = key(51_000, 42, 3478);
    let unsolicited = key(51_000, 99, 3478);

    // Unsolicited inbound UDP is dropped.
    assert!(!table.admit_inbound(unsolicited, Duration::from_secs(1)));
    assert_eq!(table.stats().dropped_untracked_inbound, 1);

    // Outbound send establishes the conntrack entry; inbound reply is accepted
    // and refreshes idle timeout.
    assert_eq!(
        table.admit_outbound(flow, 32, Duration::from_secs(1)),
        UdpOutboundDecision::NewFlow
    );
    assert!(table.admit_inbound(flow, Duration::from_secs(8)));
    // Still active at t=17s because t=8s inbound reply refreshed it.
    assert!(table.admit_inbound(flow, Duration::from_secs(17)));
    // Idle past 10s (t=27s) -> expired and dropped.
    assert!(!table.admit_inbound(flow, Duration::from_secs(27)));
    assert_eq!(table.stats().active_flows, 0);
    assert_eq!(table.stats().dropped_untracked_inbound, 2);
}

#[test]
fn retain_flows_drops_revoked_destinations_immediately() {
    let mut table = UdpFlowTable::new(UdpFlowLimits::default(), Duration::ZERO);
    let keep_flow = key(42_000, 1, 3478);
    let drop_flow = key(42_001, 2, 443);

    assert_eq!(
        table.admit_outbound(keep_flow, 64, Duration::from_secs(1)),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(
        table.admit_outbound(drop_flow, 64, Duration::from_secs(1)),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(table.retain_flows(|k| k.remote.port() != 443), 1);
    assert!(table.admit_inbound(keep_flow, Duration::from_secs(2)));
    assert!(!table.admit_inbound(drop_flow, Duration::from_secs(2)));
}

#[test]
fn per_flow_rate_limits_isolate_noisy_flow_from_peer_flow() {
    let limits = UdpFlowLimits {
        max_flows: 16,
        idle_timeout: Duration::from_secs(60),
        max_packets_per_sec: 100,
        packet_burst: 100,
        max_bytes_per_sec: 100_000,
        byte_burst: 100_000,
        per_flow_max_packets_per_sec: 2,
        per_flow_packet_burst: 2,
        per_flow_max_bytes_per_sec: 500,
        per_flow_byte_burst: 500,
    };
    let mut table = UdpFlowTable::new(limits, Duration::ZERO);
    let noisy = key(43_000, 1, 3478);
    let quiet = key(43_001, 2, 3478);

    assert_eq!(
        table.admit_outbound(noisy, 100, Duration::ZERO),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(
        table.admit_outbound(noisy, 100, Duration::ZERO),
        UdpOutboundDecision::ExistingFlow
    );
    // Third packet on `noisy` hits its per-flow packet limit.
    assert_eq!(
        table.admit_outbound(noisy, 100, Duration::ZERO),
        UdpOutboundDecision::Dropped(UdpFlowDropReason::PacketRateLimited)
    );
    // `quiet` still has its own full per-flow bucket and is unaffected.
    assert_eq!(
        table.admit_outbound(quiet, 200, Duration::ZERO),
        UdpOutboundDecision::NewFlow
    );
    // A 301-byte datagram on `quiet` exceeds its remaining 300-byte per-flow
    // burst without consuming a packet token.
    assert_eq!(
        table.admit_outbound(quiet, 301, Duration::ZERO),
        UdpOutboundDecision::Dropped(UdpFlowDropReason::ByteRateLimited)
    );
    assert_eq!(
        table.admit_outbound(quiet, 300, Duration::ZERO),
        UdpOutboundDecision::ExistingFlow
    );
}

#[test]
fn evict_idle_keys_and_remove_return_reclaimed_flows() {
    let limits = UdpFlowLimits {
        max_flows: 8,
        idle_timeout: Duration::from_secs(10),
        ..UdpFlowLimits::default()
    };
    let mut table = UdpFlowTable::new(limits, Duration::ZERO);
    let flow_a = key(44_000, 1, 3478);
    let flow_b = key(44_001, 2, 3478);

    assert_eq!(
        table.admit_outbound(flow_a, 32, Duration::from_secs(1)),
        UdpOutboundDecision::NewFlow
    );
    assert_eq!(
        table.admit_outbound(flow_b, 32, Duration::from_secs(6)),
        UdpOutboundDecision::NewFlow
    );
    assert!(table.has_active_flow(&flow_a, Duration::from_secs(10)));
    assert_eq!(table.evict_idle_keys(Duration::from_secs(11)), vec![flow_a]);
    assert!(!table.has_active_flow(&flow_a, Duration::from_secs(11)));
    assert!(table.remove(&flow_b));
    assert!(!table.remove(&flow_b));
    assert_eq!(table.stats().active_flows, 0);
}
