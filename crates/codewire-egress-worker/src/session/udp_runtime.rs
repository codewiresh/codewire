//! Bounded worker-side outbound UDP datagram runtime (#6844).
//!
//! Only active when the session's [`EgressBroker`] opts into outbound workload
//! UDP (`supports_outbound_udp() == true`). Enforces:
//! - hard per-Sandbox max-session and idle-timeout caps via [`UdpFlowTable`],
//! - per-Sandbox and per-flow packet/byte token-bucket rate limits,
//! - broker admission (`authorize_udp`, including intercepted-host UDP/443
//!   refusal and protected-address enforcement) plus the worker's own
//!   unconditional protected-range floor,
//! - immediate bidirectional teardown when a flow is revoked by
//!   `EstablishedFlow::Udp` on a live policy or interception update, and
//! - drop-on-full bounded queues so UDP traffic never stalls TCP or DNS.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_netstack::{build_ipv4_udp_icmp_admin_prohibited, parse_canonical_ipv4_udp_datagram};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::broker_control::RefusalTransport;

use super::drops::WorkerDropTotals;
use super::udp_bridge::{IPV4_UDP_HEADER_LEN, build_ipv4_udp_packet};
use super::udp_flow::{TokenBucket, UdpFlowKey, UdpFlowLimits, UdpFlowTable, UdpOutboundDecision};
use super::{
    BoxedUdpFlow, EgressBroker, NetworkSessionError, SessionAddresses, UdpFlow,
    worker_forbids_destination,
};

/// Maximum concurrent `authorize_udp` + `connect_udp` opens in flight per
/// session so a burst of new 5-tuples bounds broker IPC and task memory.
pub const MAX_UDP_OPENS_IN_FLIGHT: usize = 32;
/// Bounded per-flow outbound datagram queue; full queues drop immediately.
pub const UDP_SESSION_OUTBOUND_QUEUE: usize = 64;
/// Strict host-wire UDP payload cap (1500 B Ethernet MTU - 28 B IPv4/UDP
/// header) so hosted's 65,000-byte TUN MTU never emits fragmented Internet UDP.
pub const MAX_UDP_WORKLOAD_PAYLOAD: usize = 1_472;
/// Sustained synthetic ICMP refusal replies per second per Sandbox.
pub const DEFAULT_UDP_ICMP_REFUSALS_PER_SEC: u64 = 20;
/// Burst capacity for synthetic ICMP refusal replies per Sandbox.
pub const DEFAULT_UDP_ICMP_REFUSAL_BURST: u64 = 20;
/// Periodic re-admission interval for long-lived UDP flows so trickle traffic
/// cannot keep a named-rule flow open past DNS lease expiry or IP reassignment.
pub const DEFAULT_UDP_FLOW_READMIT_INTERVAL: Duration = Duration::from_secs(60);

const MIN_REAP_INTERVAL: Duration = Duration::from_millis(100);
const MAX_REAP_INTERVAL: Duration = Duration::from_secs(5);

/// How [`UdpSessionRuntime::handle_guest_packet`] classified a non-DNS,
/// non-TCP packet from the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UdpPacketDisposition {
    /// Not a canonical unfragmented IPv4 UDP datagram.
    NotUdp,
    /// Canonical IPv4 UDP datagram with a spoofed source IP or zero port.
    SpoofedSource,
    /// Addressed to the worker gateway IP (for example non-A/AAAA DNS to
    /// `worker:53`): route to the refusal path, never open an outbound flow.
    RefuseLocal,
    /// Consumed by the UDP runtime (forwarded, opening, rate-limited, or
    /// dropped at capacity).
    Handled,
}

pub(super) struct UdpOpenOutcome {
    key: UdpFlowKey,
    raw_packet: Vec<u8>,
    first_payload: Vec<u8>,
    result: Option<BoxedUdpFlow>,
}

struct ActiveUdpSession {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    tasks: [JoinHandle<()>; 2],
    last_authorized: Duration,
}

impl Drop for ActiveUdpSession {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Stateful per-session outbound UDP runtime owned by `dispatch_packets`.
pub(super) struct UdpSessionRuntime {
    addresses: SessionAddresses,
    max_payload: usize,
    started_at: Instant,
    readmit_interval: Duration,
    icmp_limiter: TokenBucket,
    table: Arc<Mutex<UdpFlowTable>>,
    sessions: HashMap<UdpFlowKey, ActiveUdpSession>,
    opening: HashSet<UdpFlowKey>,
    opens: JoinSet<UdpOpenOutcome>,
    reauthorizing: HashSet<UdpFlowKey>,
    reauthorizations: JoinSet<(UdpFlowKey, bool)>,
    closed_tx: mpsc::Sender<UdpFlowKey>,
    closed_rx: mpsc::Receiver<UdpFlowKey>,
    reap_interval: Interval,
}

impl UdpSessionRuntime {
    pub(super) fn new(addresses: SessionAddresses, mtu: usize, limits: UdpFlowLimits) -> Self {
        let max_payload = mtu
            .saturating_sub(IPV4_UDP_HEADER_LEN)
            .min(MAX_UDP_WORKLOAD_PAYLOAD);
        let started_at = Instant::now();
        let closed_capacity = limits.max_flows.saturating_mul(2).max(16);
        let (closed_tx, closed_rx) = mpsc::channel(closed_capacity);
        let reap_period = (limits.idle_timeout / 4).clamp(MIN_REAP_INTERVAL, MAX_REAP_INTERVAL);
        let mut reap_interval = tokio::time::interval(reap_period);
        reap_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            addresses,
            max_payload,
            started_at,
            readmit_interval: DEFAULT_UDP_FLOW_READMIT_INTERVAL,
            icmp_limiter: TokenBucket::new(
                DEFAULT_UDP_ICMP_REFUSALS_PER_SEC,
                DEFAULT_UDP_ICMP_REFUSAL_BURST,
                Duration::ZERO,
            ),
            table: Arc::new(Mutex::new(UdpFlowTable::new(limits, Duration::ZERO))),
            sessions: HashMap::new(),
            opening: HashSet::new(),
            opens: JoinSet::new(),
            reauthorizing: HashSet::new(),
            reauthorizations: JoinSet::new(),
            closed_tx,
            closed_rx,
            reap_interval,
        }
    }

    pub(super) fn has_pending_opens(&self) -> bool {
        !self.opens.is_empty() || !self.reauthorizations.is_empty()
    }

    #[cfg(test)]
    pub(super) fn max_payload(&self) -> usize {
        self.max_payload
    }

    #[cfg(test)]
    pub(super) fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    #[cfg(test)]
    pub(super) fn with_readmit_interval(mut self, interval: Duration) -> Self {
        self.readmit_interval = interval;
        self
    }

    /// Drives one background UDP runtime event (an open completion, a periodic
    /// re-admission completion, a revoked or closed session notification, or
    /// an idle-expiry / re-admission sweep).
    pub(super) async fn drive<B: EgressBroker>(
        &mut self,
        outbound_to_guest: &mpsc::Sender<Vec<u8>>,
        broker: &Arc<B>,
    ) -> Result<(), NetworkSessionError> {
        let has_opens = !self.opens.is_empty();
        let has_reauths = !self.reauthorizations.is_empty();
        let has_sessions = !self.sessions.is_empty();
        tokio::select! {
            biased;
            outcome = self.opens.join_next(), if has_opens => {
                if let Some(Ok(outcome)) = outcome {
                    self.finish_open(outcome, outbound_to_guest).await?;
                }
            }
            reauth = self.reauthorizations.join_next(), if has_reauths => {
                if let Some(Ok((key, allowed))) = reauth {
                    self.finish_reauthorization(key, allowed);
                }
            }
            closed = self.closed_rx.recv() => {
                if let Some(key) = closed {
                    self.handle_closed(key);
                }
            }
            _ = self.reap_interval.tick(), if has_sessions => {
                self.reap_idle();
                self.spawn_due_reauthorizations(broker);
            }
        }
        Ok(())
    }

    fn finish_reauthorization(&mut self, key: UdpFlowKey, allowed: bool) {
        self.reauthorizing.remove(&key);
        if !allowed {
            self.handle_closed(key);
            return;
        }
        let now = self.elapsed();
        if let Some(session) = self.sessions.get_mut(&key) {
            session.last_authorized = now;
        }
    }

    /// Re-checks broker authorization for long-lived active UDP flows whose
    /// `last_authorized` timestamp has aged past `readmit_interval`, so
    /// trickle keepalives cannot hold a named-rule flow open indefinitely
    /// after DNS lease expiry or IP reassignment.
    pub(super) fn spawn_due_reauthorizations<B: EgressBroker>(&mut self, broker: &Arc<B>) {
        let now = self.elapsed();
        let guest_ip = self.addresses.guest;
        let due: Vec<UdpFlowKey> = self
            .sessions
            .iter()
            .filter(|(key, session)| {
                !self.reauthorizing.contains(*key)
                    && now.saturating_sub(session.last_authorized) >= self.readmit_interval
            })
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            if self.reauthorizations.len() >= MAX_UDP_OPENS_IN_FLIGHT {
                break;
            }
            self.reauthorizing.insert(key);
            let broker = Arc::clone(broker);
            let flow = UdpFlow {
                source: SocketAddr::V4(SocketAddrV4::new(guest_ip, key.guest_port)),
                destination: SocketAddr::V4(key.remote),
            };
            self.reauthorizations.spawn(async move {
                let allowed = !worker_forbids_destination(flow.destination.ip())
                    && broker.authorize_udp(flow).await.is_ok();
                (key, allowed)
            });
        }
    }

    fn elapsed(&self) -> Duration {
        Instant::now().saturating_duration_since(self.started_at)
    }

    /// Reclaims idle-expired flows from [`UdpFlowTable`] and immediately
    /// aborts their background I/O tasks.
    pub(super) fn reap_idle(&mut self) -> usize {
        let now = self.elapsed();
        self.reap_idle_at(now)
    }

    fn reap_idle_at(&mut self, now: Duration) -> usize {
        let expired = self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evict_idle_keys(now);
        for key in &expired {
            self.sessions.remove(key);
        }
        expired.len()
    }

    /// Tears down one session whose send or receive task ended (including
    /// immediate teardown after `EstablishedFlow::Udp` revocation).
    fn handle_closed(&mut self, key: UdpFlowKey) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        self.sessions.remove(&key);
    }

    /// Handles one non-DNS, non-TCP guest packet.
    pub(super) fn handle_guest_packet<B: EgressBroker>(
        &mut self,
        packet: &[u8],
        broker: &Arc<B>,
        drops: &WorkerDropTotals,
    ) -> UdpPacketDisposition {
        let Ok(datagram) = parse_canonical_ipv4_udp_datagram(packet) else {
            return UdpPacketDisposition::NotUdp;
        };
        let SocketAddr::V4(source) = datagram.source else {
            return UdpPacketDisposition::NotUdp;
        };
        let SocketAddr::V4(destination) = datagram.destination else {
            return UdpPacketDisposition::NotUdp;
        };
        if *source.ip() != self.addresses.guest || source.port() == 0 || destination.port() == 0 {
            drops.record_spoofed_source(RefusalTransport::Udp);
            return UdpPacketDisposition::SpoofedSource;
        }
        if *destination.ip() == self.addresses.worker {
            return UdpPacketDisposition::RefuseLocal;
        }
        let Some(payload) = packet.get(IPV4_UDP_HEADER_LEN..) else {
            return UdpPacketDisposition::Handled;
        };
        if payload.len() > self.max_payload {
            return UdpPacketDisposition::Handled;
        }

        let now = self.elapsed();
        self.reap_idle_at(now);

        let key = UdpFlowKey {
            guest_port: source.port(),
            remote: destination,
        };
        if let Some(session) = self.sessions.get(&key) {
            let decision = self
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .admit_outbound(key, payload.len(), now);
            if matches!(
                decision,
                UdpOutboundDecision::ExistingFlow | UdpOutboundDecision::NewFlow
            ) {
                // Drop-on-full: a guest UDP flood must never stall TCP or DNS.
                let _ = session.outbound_tx.try_send(payload.to_vec());
            }
            return UdpPacketDisposition::Handled;
        }

        if self.opening.contains(&key) || self.opens.len() >= MAX_UDP_OPENS_IN_FLIGHT {
            return UdpPacketDisposition::Handled;
        }
        let max_flows = {
            let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            if !table.can_accept_new_flow(now) {
                return UdpPacketDisposition::Handled;
            }
            table.limits().max_flows
        };
        if self.sessions.len() + self.opening.len() >= max_flows {
            return UdpPacketDisposition::Handled;
        }

        self.opening.insert(key);
        let broker = Arc::clone(broker);
        let udp_flow = UdpFlow {
            source: datagram.source,
            destination: datagram.destination,
        };
        let raw_packet = packet.to_vec();
        let first_payload = payload.to_vec();
        self.opens.spawn(async move {
            // Keep broker.authorize_udp first so refusal telemetry always
            // records blocked attempts (including intercepted UDP/443 and
            // protected addresses), then enforce the worker's unconditional
            // protected-range floor before opening a datagram flow.
            let result = match broker.authorize_udp(udp_flow).await {
                Ok(()) if !worker_forbids_destination(udp_flow.destination.ip()) => {
                    broker.connect_udp(udp_flow).await.ok()
                }
                _ => None,
            };
            UdpOpenOutcome {
                key,
                raw_packet,
                first_payload,
                result,
            }
        });
        UdpPacketDisposition::Handled
    }

    /// Completes one background `authorize_udp` + `connect_udp` attempt.
    async fn finish_open(
        &mut self,
        outcome: UdpOpenOutcome,
        outbound_to_guest: &mpsc::Sender<Vec<u8>>,
    ) -> Result<(), NetworkSessionError> {
        self.opening.remove(&outcome.key);
        let Some(flow) = outcome.result else {
            if self.addresses == SessionAddresses::HOSTED_BROKER
                && self.icmp_limiter.try_consume(1, self.elapsed())
                && let Some(refusal) =
                    build_ipv4_udp_icmp_admin_prohibited(&outcome.raw_packet, self.addresses.worker)
            {
                outbound_to_guest
                    .send(refusal)
                    .await
                    .map_err(|_| NetworkSessionError::Engine)?;
            }
            return Ok(());
        };

        let now = self.elapsed();
        self.reap_idle_at(now);
        let decision = self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit_outbound(outcome.key, outcome.first_payload.len(), now);
        if !matches!(
            decision,
            UdpOutboundDecision::NewFlow | UdpOutboundDecision::ExistingFlow
        ) {
            return Ok(());
        }

        let session = self.spawn_session(outcome.key, flow, outbound_to_guest.clone(), now);
        // Drop-on-full: newly created queue has capacity 64, so the initial
        // datagram always fits unless the writer already exited.
        let _ = session.outbound_tx.try_send(outcome.first_payload);
        self.sessions.insert(outcome.key, session);
        Ok(())
    }

    fn spawn_session(
        &self,
        key: UdpFlowKey,
        flow: BoxedUdpFlow,
        outbound_to_guest: mpsc::Sender<Vec<u8>>,
        authorized_at: Duration,
    ) -> ActiveUdpSession {
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(UDP_SESSION_OUTBOUND_QUEUE);
        let write_flow = Arc::clone(&flow);
        let write_table = Arc::clone(&self.table);
        let write_closed = self.closed_tx.clone();
        let write_task = tokio::spawn(async move {
            while let Some(payload) = outbound_rx.recv().await {
                if write_flow.send(&payload).await.is_err() {
                    write_table
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&key);
                    // Notify the dispatcher to abort the sibling reader task;
                    // ignore if the dispatcher is already shutting down.
                    let _ = write_closed.try_send(key);
                    break;
                }
            }
        });

        let read_table = Arc::clone(&self.table);
        let read_closed = self.closed_tx.clone();
        let started_at = self.started_at;
        let guest_ip = self.addresses.guest;
        let max_payload = self.max_payload;
        let read_task = tokio::spawn(async move {
            let mut buf = vec![0_u8; max_payload];
            loop {
                match flow.recv(&mut buf).await {
                    Ok(0) | Err(_) => {
                        read_table
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&key);
                        // Notify the dispatcher to abort the sibling writer
                        // task; ignore if the dispatcher is already ending.
                        let _ = read_closed.try_send(key);
                        break;
                    }
                    Ok(len) => {
                        let now = Instant::now().saturating_duration_since(started_at);
                        let admitted = read_table
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .admit_inbound(key, now);
                        if !admitted {
                            let _ = read_closed.try_send(key);
                            break;
                        }
                        let Some(frame) = build_ipv4_udp_packet(
                            key.remote,
                            SocketAddrV4::new(guest_ip, key.guest_port),
                            &buf[..len],
                            max_payload,
                        ) else {
                            continue;
                        };
                        // Drop-on-full: never block the reader or wake a paused VM.
                        let _ = outbound_to_guest.try_send(frame);
                    }
                }
            }
        });

        ActiveUdpSession {
            outbound_tx,
            tasks: [write_task, read_task],
            last_authorized: authorized_at,
        }
    }
}

/// Validates a guest UDP flow tuple before crossing broker IPC: source must be
/// the session's assigned guest IP and both ports must be non-zero.
pub(crate) fn admit_guest_udp_flow(
    addresses: SessionAddresses,
    flow: UdpFlow,
) -> std::io::Result<SocketAddr> {
    if flow.source.ip() != IpAddr::V4(addresses.guest)
        || flow.source.port() == 0
        || flow.destination.port() == 0
    {
        return Err(super::denied());
    }
    Ok(flow.destination)
}
