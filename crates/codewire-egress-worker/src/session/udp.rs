//! Guest UDP the worker does not carry (#3997). Only a DNS A or AAAA question
//! to the worker's own resolver is carried. Every other well-formed,
//! unfragmented IPv4 datagram from the guest is dropped, with no reply, and
//! reported to the broker, which records it as refused (`udp_not_carried`)
//! against its destination address and port, folded as it folds a refused
//! dial (SPEC "Networking and egress").
//!
//! ICMP, IPv6, and malformed or fragmented packets are still dropped with no
//! record: recording them is outside what the refusal log promises.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use codewire_netstack::parse_canonical_ipv4_udp_datagram;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::broker_control::RefusalTransport;

use super::EgressBroker;
use super::drops::WorkerDropTotals;

/// Distinct destinations queued or in flight at once, so a datagram flood
/// bounds memory and work. Reports are drained serially by one task so
/// concurrent UDP datagrams never contend with each other on the broker's
/// single admission IPC session; `BrokerIpcClient::refuse_udp` remains
/// best-effort (`try_checkout`) so a report still never delays a TCP
/// admission.
pub(super) const MAX_UDP_REFUSALS_IN_FLIGHT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnqueueOutcome {
    Enqueued,
    Duplicate,
    Full,
}

#[derive(Default)]
struct PendingUdpRefusals {
    active: Option<SocketAddr>,
    queued: VecDeque<SocketAddr>,
}

impl PendingUdpRefusals {
    fn enqueue(&mut self, destination: SocketAddr) -> EnqueueOutcome {
        if self.active == Some(destination) || self.queued.contains(&destination) {
            return EnqueueOutcome::Duplicate;
        }
        let total = self.queued.len() + usize::from(self.active.is_some());
        if total >= MAX_UDP_REFUSALS_IN_FLIGHT {
            return EnqueueOutcome::Full;
        }
        self.queued.push_back(destination);
        EnqueueOutcome::Enqueued
    }

    fn take_next(&mut self) -> Option<SocketAddr> {
        let next = self.queued.pop_front();
        self.active = next;
        next
    }

    fn finish_active(&mut self) {
        self.active = None;
    }
}

/// The reports queued and in flight, one per destination, drained serially by
/// a single task: a datagram to a destination already queued or in flight is
/// deduplicated (as a retransmitted SYN is while its dial runs), while a
/// distinct destination past the bound is dropped unsent and counted via
/// `EgressBroker::note_dropped_udp_refusal` so the refusal log surfaces it.
/// The broker folds what does arrive into one row per destination and port,
/// within its record limits.
#[derive(Default)]
pub(super) struct UdpRefusals {
    pending: Arc<Mutex<PendingUdpRefusals>>,
    wake: Arc<Notify>,
    reporter: Option<JoinHandle<()>>,
}

impl Drop for UdpRefusals {
    fn drop(&mut self) {
        if let Some(handle) = self.reporter.take() {
            handle.abort();
        }
    }
}

impl UdpRefusals {
    /// Drops `packet`, which is neither admitted DNS nor TCP, and reports it
    /// when it is a guest datagram from `guest` (or counts a spoofed source).
    ///
    /// Returns `true` when `packet` was a canonical IPv4 UDP datagram from
    /// `guest` (even if its refusal report was deduplicated or counted as
    /// dropped).
    pub(super) fn refuse<B: EgressBroker>(
        &mut self,
        packet: &[u8],
        guest: Ipv4Addr,
        broker: &Arc<B>,
        drops: &WorkerDropTotals,
    ) -> bool {
        let Ok(datagram) = parse_canonical_ipv4_udp_datagram(packet) else {
            return false;
        };
        if datagram.source.ip() != IpAddr::V4(guest) {
            drops.record_spoofed_source(RefusalTransport::Udp);
            return false;
        }
        let destination = datagram.destination;
        let outcome = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enqueue(destination);
        match outcome {
            EnqueueOutcome::Enqueued => {
                self.ensure_reporter(broker);
                self.wake.notify_one();
            }
            EnqueueOutcome::Duplicate => {}
            EnqueueOutcome::Full => {
                broker.note_dropped_udp_refusal();
            }
        }
        true
    }

    fn ensure_reporter<B: EgressBroker>(&mut self, broker: &Arc<B>) {
        if self
            .reporter
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            return;
        }
        let pending = Arc::clone(&self.pending);
        let wake = Arc::clone(&self.wake);
        let broker = Arc::clone(broker);
        self.reporter = Some(tokio::spawn(async move {
            loop {
                let next = {
                    let mut guard = pending.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.take_next()
                };
                if let Some(destination) = next {
                    // A report that fails costs only its row: the datagram is
                    // dropped either way.
                    let _ = broker.refuse_udp(destination).await;
                    pending
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .finish_active();
                } else {
                    wake.notified().await;
                }
            }
        }));
    }
}
