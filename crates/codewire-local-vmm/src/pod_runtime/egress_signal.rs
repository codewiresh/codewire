//! What the Pod's own egress broker refused, told to the operator (SPEC.md
//! "Boundary signals", #7479). The broker allows only the Pod's platform
//! peers; a guest connection that bypasses the daemon's stream to cw-egress
//! is refused there, into the runner's refusal log, which nothing else in a
//! hosted Pod reads.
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
use crate::runner::RunningVm;

pub(super) const MARKER: &str = "standard runtime: egress-refusal ";
pub(super) const INTERVAL: Duration = Duration::from_secs(10);

/// One boot's lines: what it last wrote for each reason and transport, and
/// when it may write again.
pub(super) struct RefusalSignal {
    generation: u64,
    written: BTreeMap<(RefusalReason, RefusalTransport), u64>,
    next: Instant,
}

impl RefusalSignal {
    pub(super) fn new(generation: u64, now: Instant) -> Self {
        Self {
            generation,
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
        let totals = running
            .egress_refusals()
            .map(|log| log.network_totals())
            .unwrap_or_default();
        for line in self.lines(now, &totals) {
            eprintln!("{line}");
        }
    }

    /// The lines for the totals that grew since the last were written, or
    /// none before [`INTERVAL`] has passed since then.
    fn lines(&mut self, now: Instant, totals: &[RefusalTotal]) -> Vec<String> {
        if now < self.next {
            return Vec::new();
        }
        self.next = now + INTERVAL;
        let mut lines = Vec::new();
        for total in totals {
            let written = self
                .written
                .entry((total.reason, total.transport))
                .or_default();
            let count = total.count.saturating_sub(*written);
            if count == 0 {
                continue;
            }
            *written = total.count;
            lines.push(format!(
                "{MARKER}{{\"generation\":{},\"reason\":\"{}\",\"transport\":\"{}\",\"count\":{count}}}",
                self.generation,
                total.reason.code(),
                total.transport.code(),
            ));
        }
        lines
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

    #[test]
    fn writes_what_grew_once_per_interval_and_nothing_else() {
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

        assert_eq!(signal.lines(start, &[protected(3)]), Vec::<String>::new());
        assert_eq!(
            signal.lines(start + INTERVAL, &[protected(3), udp(1)]),
            vec![
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"protected_address\",\"transport\":\"tcp\",\"count\":3}",
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"udp_not_carried\",\"transport\":\"udp\",\"count\":1}",
            ]
        );
        // Not due again yet, however much was refused.
        assert_eq!(
            signal.lines(start + INTERVAL + Duration::from_secs(9), &[protected(500)]),
            Vec::<String>::new()
        );
        // Due: only what grew, by how much.
        assert_eq!(
            signal.lines(start + INTERVAL * 2, &[protected(500), udp(1)]),
            vec![
                "standard runtime: egress-refusal {\"generation\":7,\"reason\":\"protected_address\",\"transport\":\"tcp\",\"count\":497}",
            ]
        );
        // Nothing grew: no line.
        assert_eq!(
            signal.lines(start + INTERVAL * 3, &[protected(500), udp(1)]),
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
        );
        assert_eq!(lines.len(), 1);
        let object = lines[0]
            .strip_prefix(MARKER)
            .expect("the line starts with the marker");
        let value: serde_json::Value = serde_json::from_str(object).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "generation": 2,
                "reason": "name_not_allowed",
                "transport": "dns",
                "count": 4,
            })
        );
    }
}
