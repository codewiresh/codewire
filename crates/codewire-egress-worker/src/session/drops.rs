//! Guest packets the network worker drops before consulting the egress broker
//! (SPEC.md "Boundary signals", #7479).
//!
//! Three bounds sit in the confined packet loop ahead of any broker IPC:
//! packets whose IPv4 source address is not the session's assigned guest
//! address (`spoofed_source`), DNS questions past [`super::MAX_DNS_IN_FLIGHT`]
//! (`dns_limit`), and TCP initial SYNs past [`super::MAX_TCP_DIALS_IN_FLIGHT`]
//! (`dial_limit`). Totals never shrink and wake a control-channel reader when
//! any slot grows.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Notify;

use crate::broker_control::RefusalTransport;

/// Why the network worker dropped a guest packet before consulting the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkerDropReason {
    SpoofedSource,
    DnsLimit,
    DialLimit,
}

impl WorkerDropReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::SpoofedSource => "spoofed_source",
            Self::DnsLimit => "dns_limit",
            Self::DialLimit => "dial_limit",
        }
    }

    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SpoofedSource => 0,
            Self::DnsLimit => 1,
            Self::DialLimit => 2,
        }
    }

    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::SpoofedSource),
            1 => Some(Self::DnsLimit),
            2 => Some(Self::DialLimit),
            _ => None,
        }
    }

    /// Whether `transport` is one this drop reason can occur on.
    pub const fn accepts_transport(self, transport: RefusalTransport) -> bool {
        match self {
            Self::SpoofedSource => true,
            Self::DnsLimit => matches!(transport, RefusalTransport::Dns),
            Self::DialLimit => matches!(transport, RefusalTransport::Tcp),
        }
    }
}

/// How many packets the worker dropped under one reason and transport since
/// the VM started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerDropTotal {
    pub reason: WorkerDropReason,
    pub transport: RefusalTransport,
    pub count: u64,
}

/// Monotonic per-session packet-drop counters shared with a control-socket
/// reporter.
#[derive(Debug, Default)]
pub struct WorkerDropTotals {
    spoofed_dns: AtomicU64,
    spoofed_tcp: AtomicU64,
    spoofed_udp: AtomicU64,
    dns_limit: AtomicU64,
    dial_limit: AtomicU64,
    changed: Notify,
}

impl WorkerDropTotals {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn watch(self: &Arc<Self>) -> WorkerDropWatch {
        WorkerDropWatch(Arc::clone(self))
    }

    pub fn record_spoofed_source(&self, transport: RefusalTransport) {
        let slot = match transport {
            RefusalTransport::Dns => &self.spoofed_dns,
            RefusalTransport::Tcp => &self.spoofed_tcp,
            RefusalTransport::Udp => &self.spoofed_udp,
        };
        increment_saturating(slot);
        self.changed.notify_one();
    }

    pub fn record_dns_limit(&self) {
        increment_saturating(&self.dns_limit);
        self.changed.notify_one();
    }

    pub fn record_dial_limit(&self) {
        increment_saturating(&self.dial_limit);
        self.changed.notify_one();
    }

    /// Every non-zero total, ordered by reason and transport.
    pub fn totals(&self) -> Vec<WorkerDropTotal> {
        let slots = [
            (
                WorkerDropReason::SpoofedSource,
                RefusalTransport::Dns,
                self.spoofed_dns.load(Ordering::Relaxed),
            ),
            (
                WorkerDropReason::SpoofedSource,
                RefusalTransport::Tcp,
                self.spoofed_tcp.load(Ordering::Relaxed),
            ),
            (
                WorkerDropReason::SpoofedSource,
                RefusalTransport::Udp,
                self.spoofed_udp.load(Ordering::Relaxed),
            ),
            (
                WorkerDropReason::DnsLimit,
                RefusalTransport::Dns,
                self.dns_limit.load(Ordering::Relaxed),
            ),
            (
                WorkerDropReason::DialLimit,
                RefusalTransport::Tcp,
                self.dial_limit.load(Ordering::Relaxed),
            ),
        ];
        slots
            .into_iter()
            .filter_map(|(reason, transport, count)| {
                (count > 0).then_some(WorkerDropTotal {
                    reason,
                    transport,
                    count,
                })
            })
            .collect()
    }
}

/// Read-only view of [`WorkerDropTotals`] that wakes when any counter grows.
#[derive(Clone, Debug)]
pub struct WorkerDropWatch(Arc<WorkerDropTotals>);

impl WorkerDropWatch {
    pub fn totals(&self) -> Vec<WorkerDropTotal> {
        self.0.totals()
    }

    /// Completes after a drop counter grows. One wake is buffered while no
    /// reader waits, and dropping the future before completion preserves it.
    pub async fn changed(&self) {
        self.0.changed.notified().await;
    }
}

fn increment_saturating(slot: &AtomicU64) {
    slot.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_report_only_non_zero_slots_in_stable_order() {
        let drops = WorkerDropTotals::new();
        assert!(drops.totals().is_empty());

        drops.record_dial_limit();
        drops.record_spoofed_source(RefusalTransport::Udp);
        drops.record_spoofed_source(RefusalTransport::Udp);
        drops.record_dns_limit();

        assert_eq!(
            drops.totals(),
            vec![
                WorkerDropTotal {
                    reason: WorkerDropReason::SpoofedSource,
                    transport: RefusalTransport::Udp,
                    count: 2,
                },
                WorkerDropTotal {
                    reason: WorkerDropReason::DnsLimit,
                    transport: RefusalTransport::Dns,
                    count: 1,
                },
                WorkerDropTotal {
                    reason: WorkerDropReason::DialLimit,
                    transport: RefusalTransport::Tcp,
                    count: 1,
                },
            ]
        );
    }

    #[tokio::test]
    async fn watch_buffers_wake_before_reader_waits() {
        let drops = WorkerDropTotals::new();
        let watch = drops.watch();
        drops.record_spoofed_source(RefusalTransport::Tcp);
        tokio::time::timeout(std::time::Duration::from_secs(1), watch.changed())
            .await
            .expect("buffered wake completes immediately");
        assert_eq!(watch.totals().len(), 1);
    }
}
