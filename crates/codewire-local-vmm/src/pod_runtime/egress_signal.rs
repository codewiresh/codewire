//! What the Pod's own egress broker and network worker refused, told to the
//! operator (SPEC.md "Boundary signals", #7479). The broker allows only the
//! Pod's platform peers, behind a confined network worker that enforces the
//! guest's source address and per-session in-flight bounds; a guest connection
//! that bypasses the daemon's stream to cw-egress is dropped by that worker or
//! refused into the runner's refusal log.
//!
//! At most every [`INTERVAL`], for each reason and transport whose total
//! grew, one line goes to standard error:
//! `standard runtime: egress-refusal {"generation":G,"reason":R,"transport":T,"count":N}`.
//! Every field is a number or one of a fixed set of codes, never a
//! destination, an address, a port or other text the guest chose, and the
//! guest can't write a line that starts `standard runtime:`
//! (`docs/dev/IDLE-STOP.md`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use codewire_egress_policy::lease::RefusalReason;

use crate::broker_control::{RefusalTotal, RefusalTransport};
use crate::network_session::{WorkerDropReason, WorkerDropTotal};
use crate::runner::RunningVm;

pub(super) const MARKER: &str = "standard runtime: egress-refusal ";
pub(super) const INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SignalReason {
    Broker(RefusalReason),
    Worker(WorkerDropReason),
}

impl SignalReason {
    const fn code(self) -> &'static str {
        match self {
            Self::Broker(reason) => reason.code(),
            Self::Worker(reason) => reason.code(),
        }
    }
}

/// One boot's lines: what it last wrote for each reason and transport, and
/// when it may write again.
pub(super) struct RefusalSignal {
    generation: u64,
    vm_id: Option<String>,
    written: BTreeMap<(SignalReason, RefusalTransport), u64>,
    next: Instant,
}

impl RefusalSignal {
    pub(super) fn new(generation: u64, now: Instant) -> Self {
        Self {
            generation,
            vm_id: None,
            written: BTreeMap::new(),
            next: now + INTERVAL,
        }
    }

    pub(super) fn with_vm_id(generation: u64, vm_id: impl Into<String>, now: Instant) -> Self {
        Self {
            generation,
            vm_id: Some(vm_id.into()),
            written: BTreeMap::new(),
            next: now + INTERVAL,
        }
    }

    /// Writes the running VM's lines when they are due.
    pub(super) fn write_when_due(&mut self, running: &RunningVm) {
        let now = Instant::now();
        if now < self.next {
            return;
        }
        let broker_totals = running
            .egress_refusals()
            .map(|log| log.network_totals())
            .unwrap_or_default();
        let worker_totals = running.worker_drop_totals();
        for line in self.lines(now, &broker_totals, &worker_totals) {
            eprintln!("{line}");
        }
    }

    /// Emits any refusal totals that grew since the last write regardless of
    /// [`INTERVAL`], for final drain on VM shutdown.
    pub(super) fn flush(&mut self, running: &RunningVm) {
        let broker_totals = running
            .egress_refusals()
            .map(|log| log.network_totals())
            .unwrap_or_default();
        let worker_totals = running.worker_drop_totals();
        for line in self.flush_lines(Instant::now(), &broker_totals, &worker_totals) {
            eprintln!("{line}");
        }
    }

    /// The lines for the totals that grew since the last were written, or
    /// none before [`INTERVAL`] has passed since then.
    fn lines(
        &mut self,
        now: Instant,
        broker_totals: &[RefusalTotal],
        worker_totals: &[WorkerDropTotal],
    ) -> Vec<String> {
        if now < self.next {
            return Vec::new();
        }
        self.flush_lines(now, broker_totals, worker_totals)
    }

    fn flush_lines(
        &mut self,
        now: Instant,
        broker_totals: &[RefusalTotal],
        worker_totals: &[WorkerDropTotal],
    ) -> Vec<String> {
        self.next = now + INTERVAL;
        let mut lines = Vec::new();
        for total in broker_totals {
            self.push_if_grown(
                &mut lines,
                SignalReason::Broker(total.reason),
                total.transport,
                total.count,
            );
        }
        for total in worker_totals {
            self.push_if_grown(
                &mut lines,
                SignalReason::Worker(total.reason),
                total.transport,
                total.count,
            );
        }
        lines
    }

    fn push_if_grown(
        &mut self,
        lines: &mut Vec<String>,
        reason: SignalReason,
        transport: RefusalTransport,
        total_count: u64,
    ) {
        let written = self.written.entry((reason, transport)).or_default();
        let count = total_count.saturating_sub(*written);
        if count == 0 {
            return;
        }
        *written = total_count;
        match self.vm_id.as_deref() {
            Some(vm_id) => {
                let encoded_vm_id =
                    serde_json::to_string(vm_id).unwrap_or_else(|_| "\"\"".to_owned());
                lines.push(format!(
                    "{MARKER}{{\"generation\":{},\"reason\":\"{}\",\"transport\":\"{}\",\"count\":{count},\"vm_id\":{encoded_vm_id}}}",
                    self.generation,
                    reason.code(),
                    transport.code(),
                ));
            }
            None => {
                lines.push(format!(
                    "{MARKER}{{\"generation\":{},\"reason\":\"{}\",\"transport\":\"{}\",\"count\":{count}}}",
                    self.generation,
                    reason.code(),
                    transport.code(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn total(reason: RefusalReason, transport: RefusalTransport, count: u64) -> RefusalTotal {
        RefusalTotal {
            reason,
            transport,
            count,
        }
    }

    fn worker_total(
        reason: WorkerDropReason,
        transport: RefusalTransport,
        count: u64,
    ) -> WorkerDropTotal {
        WorkerDropTotal {
            reason,
            transport,
            count,
        }
    }

    #[test]
    fn writes_what_grew_once_per_interval_across_broker_and_worker_totals() {
        let start = Instant::now();
        let mut signal = RefusalSignal::new(7, start);
        let protected = |count| {
            total(
                RefusalReason::ProtectedAddress,
                RefusalTransport::Tcp,
                count,
            )
        };
        let udp = |count| total(RefusalReason::UdpNotCarried, RefusalTransport::Udp, count);
        let spoofed = |count| {
            worker_total(
                WorkerDropReason::SpoofedSource,
                RefusalTransport::Udp,
                count,
            )
        };
        let dial_limit =
            |count| worker_total(WorkerDropReason::DialLimit, RefusalTransport::Tcp, count);

        assert_eq!(
            signal.lines(start, &[protected(3)], &[spoofed(2)]),
            Vec::<String>::new()
        );
        assert_eq!(
            signal.lines(
                start + INTERVAL,
                &[protected(3), udp(1)],
                &[spoofed(2), dial_limit(5)],
            ),
            vec![
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"protected_address\",\"transport\":\"tcp\",\"count\":3}",
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"udp_not_carried\",\"transport\":\"udp\",\"count\":1}",
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"spoofed_source\",\"transport\":\"udp\",\"count\":2}",
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"dial_limit\",\"transport\":\"tcp\",\"count\":5}",
            ]
        );
        // Not due again yet, however much was refused or dropped.
        assert_eq!(
            signal.lines(
                start + INTERVAL + Duration::from_secs(9),
                &[protected(500)],
                &[spoofed(99)],
            ),
            Vec::<String>::new()
        );
        // Due: only what grew, by how much.
        assert_eq!(
            signal.lines(
                start + INTERVAL * 2,
                &[protected(500), udp(1)],
                &[spoofed(2), dial_limit(8)],
            ),
            vec![
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"protected_address\",\"transport\":\"tcp\",\"count\":497}",
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"dial_limit\",\"transport\":\"tcp\",\"count\":3}",
            ]
        );
        // Nothing grew: no line.
        assert_eq!(
            signal.lines(
                start + INTERVAL * 3,
                &[protected(500), udp(1)],
                &[spoofed(2), dial_limit(8)],
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn every_line_is_the_marker_and_a_fixed_json_object() {
        let start = Instant::now();
        let mut signal = RefusalSignal::new(2, start);
        let lines = signal.lines(
            start + INTERVAL,
            &[total(
                RefusalReason::NameNotAllowed,
                RefusalTransport::Dns,
                4,
            )],
            &[worker_total(
                WorkerDropReason::DnsLimit,
                RefusalTransport::Dns,
                6,
            )],
        );
        assert_eq!(lines.len(), 2);
        for (line, expected_reason, expected_count) in [
            (&lines[0], "name_not_allowed", 4),
            (&lines[1], "dns_limit", 6),
        ] {
            let object = line
                .strip_prefix(MARKER)
                .expect("the line starts with the marker");
            let value: serde_json::Value = serde_json::from_str(object).unwrap();
            assert_eq!(
                value,
                serde_json::json!({
                    "generation": 2,
                    "reason": expected_reason,
                    "transport": "dns",
                    "count": expected_count,
                })
            );
        }
    }

    #[test]
    fn with_vm_id_emits_structured_json_matching_standard_runtime_format() {
        let start = Instant::now();
        let mut signal = RefusalSignal::with_vm_id(5, "vm-metal-42", start);

        assert!(
            signal
                .lines(
                    start,
                    &[total(
                        RefusalReason::ProtectedAddress,
                        RefusalTransport::Tcp,
                        2,
                    )],
                    &[worker_total(
                        WorkerDropReason::SpoofedSource,
                        RefusalTransport::Udp,
                        1,
                    )],
                )
                .is_empty()
        );

        let lines = signal.lines(
            start + INTERVAL,
            &[total(
                RefusalReason::ProtectedAddress,
                RefusalTransport::Tcp,
                2,
            )],
            &[worker_total(
                WorkerDropReason::SpoofedSource,
                RefusalTransport::Udp,
                1,
            )],
        );
        assert_eq!(
            lines,
            vec![
                "standard runtime: egress-refusal {\"generation\":5,\"reason\":\"protected_address\",\"transport\":\"tcp\",\"count\":2,\"vm_id\":\"vm-metal-42\"}",
                "standard runtime: egress-refusal {\"generation\":5,\"reason\":\"spoofed_source\",\"transport\":\"udp\",\"count\":1,\"vm_id\":\"vm-metal-42\"}",
            ]
        );
        for (line, expected_reason, expected_transport, expected_count) in [
            (&lines[0], "protected_address", "tcp", 2),
            (&lines[1], "spoofed_source", "udp", 1),
        ] {
            let object = line
                .strip_prefix(MARKER)
                .expect("the line starts with the standard runtime marker");
            let value: serde_json::Value = serde_json::from_str(object).unwrap();
            assert_eq!(
                value,
                serde_json::json!({
                    "generation": 5,
                    "reason": expected_reason,
                    "transport": expected_transport,
                    "count": expected_count,
                    "vm_id": "vm-metal-42",
                })
            );
        }
    }

    #[test]
    fn flush_emits_pending_refusals_before_interval_without_double_counting() {
        let start = Instant::now();
        let mut signal = RefusalSignal::with_vm_id(3, "vm-metal-short", start);
        let broker = [total(
            RefusalReason::AddressNotAllowed,
            RefusalTransport::Tcp,
            4,
        )];
        let worker = [worker_total(
            WorkerDropReason::DialLimit,
            RefusalTransport::Tcp,
            2,
        )];

        // Before INTERVAL, lines() suppresses output but flush_lines() drains it.
        assert!(
            signal
                .lines(start + Duration::from_secs(2), &broker, &worker)
                .is_empty()
        );
        let flushed = signal.flush_lines(start + Duration::from_secs(2), &broker, &worker);
        assert_eq!(flushed.len(), 2);
        assert!(flushed[0].contains("\"reason\":\"address_not_allowed\",\"transport\":\"tcp\",\"count\":4,\"vm_id\":\"vm-metal-short\""));
        assert!(flushed[1].contains("\"reason\":\"dial_limit\",\"transport\":\"tcp\",\"count\":2,\"vm_id\":\"vm-metal-short\""));

        // A subsequent tick or flush with unchanged totals emits nothing.
        assert!(
            signal
                .lines(start + Duration::from_secs(2) + INTERVAL, &broker, &worker)
                .is_empty()
        );
        assert!(
            signal
                .flush_lines(start + Duration::from_secs(2) + INTERVAL, &broker, &worker)
                .is_empty()
        );
    }
}
