//! What an operator is told about the refusals a stored report carried
//! (SPEC.md "Boundary signals", #7479): a counter by reason and transport,
//! and one log line for a report that holds `protected_address` refusals.
//! Both are written only after the report's transaction commits, and
//! neither carries a destination, an address, a port or a policy: the guest
//! chooses those, and the audit log already keeps them for the Sandbox's
//! members.

use std::sync::OnceLock;

use codewire_egress_policy::lease::RefusalReason;
use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

use super::{ReportedRecord, Transport};

static REFUSALS: OnceLock<IntCounterVec> = OnceLock::new();

fn refusals_metric() -> &'static IntCounterVec {
    REFUSALS.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_egress_refusals_total",
                "Stored cw-egress refusals by closed reason and transport."
            ),
            &["reason", "transport"]
        )
        .expect("egress refusal metric registration must be unique")
    })
}

const fn transport_label(transport: Transport) -> &'static str {
    match transport {
        Transport::Dns => "dns",
        Transport::Tcp { .. } => "tcp",
        Transport::Udp { .. } => "udp",
    }
}

/// The protected-address refusals of one report, summed per transport.
#[derive(Debug, Default, PartialEq, Eq)]
struct Protected {
    dns: u64,
    tcp: u64,
    udp: u64,
}

impl Protected {
    fn add(&mut self, transport: Transport, count: u64) {
        let total = match transport {
            Transport::Dns => &mut self.dns,
            Transport::Tcp { .. } => &mut self.tcp,
            Transport::Udp { .. } => &mut self.udp,
        };
        *total = total.saturating_add(count);
    }

    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Counts each refused record of a report stored for `environment_id`, and
/// writes one line when any was a protected address. Call it only once the
/// report's transaction has committed.
pub(super) fn after_commit(environment_id: &str, records: &[ReportedRecord]) {
    let protected = count(records);
    if !protected.is_empty() {
        tracing::warn!(
            environment_id,
            dns = protected.dns,
            tcp = protected.tcp,
            udp = protected.udp,
            "egress protected-address refusals stored"
        );
    }
}

fn count(records: &[ReportedRecord]) -> Protected {
    let mut protected = Protected::default();
    for record in records {
        let Some(reason) = record.outcome else {
            continue;
        };
        refusals_metric()
            .with_label_values(&[reason.code(), transport_label(record.transport)])
            .inc_by(record.count);
        if reason == RefusalReason::ProtectedAddress {
            protected.add(record.transport, record.count);
        }
    }
    protected
}

#[cfg(test)]
mod tests {
    use prometheus::{Encoder, TextEncoder};

    use super::*;
    use crate::egress::reports::ReportedDestination;

    fn record(outcome: Option<RefusalReason>, transport: Transport, count: u64) -> ReportedRecord {
        ReportedRecord {
            destination: ReportedDestination::Name("signal-test.example".to_owned()),
            address: Some("192.0.2.77".to_owned()),
            transport,
            outcome,
            policy_reference: "open".to_owned(),
            policy_revision: 1,
            policy_digest: [0; 32],
            first_seen_unix_ms: 1,
            last_seen_unix_ms: 2,
            count,
        }
    }

    fn total(reason: &str, transport: &str) -> u64 {
        refusals_metric()
            .with_label_values(&[reason, transport])
            .get()
    }

    // The counter is process-wide and tests run in parallel, so each test
    // asserts on reason and transport pairs no other test touches.
    #[test]
    fn counts_refusals_by_reason_and_transport_and_sums_protected_ones() {
        let before_protected_tcp = total("protected_address", "tcp");
        let before_protected_udp = total("protected_address", "udp");
        let before_name_dns = total("name_not_allowed", "dns");
        let protected = count(&[
            record(
                Some(RefusalReason::ProtectedAddress),
                Transport::Tcp { port: 80 },
                3,
            ),
            record(
                Some(RefusalReason::ProtectedAddress),
                Transport::Tcp { port: 22 },
                2,
            ),
            record(
                Some(RefusalReason::ProtectedAddress),
                Transport::Udp { port: 53 },
                1,
            ),
            record(Some(RefusalReason::NameNotAllowed), Transport::Dns, 4),
            // A pass is never a refusal.
            record(None, Transport::Tcp { port: 443 }, 9),
        ]);
        assert_eq!(
            protected,
            Protected {
                dns: 0,
                tcp: 5,
                udp: 1
            }
        );
        assert_eq!(total("protected_address", "tcp"), before_protected_tcp + 5);
        assert_eq!(total("protected_address", "udp"), before_protected_udp + 1);
        assert_eq!(total("name_not_allowed", "dns"), before_name_dns + 4);
    }

    #[test]
    fn a_report_without_protected_refusals_writes_no_line() {
        assert!(
            count(&[record(
                Some(RefusalReason::PortNotAllowed),
                Transport::Tcp { port: 8080 },
                1
            )])
            .is_empty()
        );
        assert!(count(&[record(None, Transport::Dns, 1)]).is_empty());
    }

    #[test]
    fn the_counter_carries_no_destination_address_port_or_policy() {
        count(&[record(
            Some(RefusalReason::AddressNotAllowed),
            Transport::Tcp { port: 6443 },
            1,
        )]);
        let mut rendered = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut rendered)
            .unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        let lines: Vec<_> = rendered
            .lines()
            .filter(|line| line.starts_with("codewire_egress_refusals_total"))
            .collect();
        assert!(lines.iter().any(|line| line.contains(
            "codewire_egress_refusals_total{reason=\"address_not_allowed\",transport=\"tcp\"}"
        )));
        for line in lines {
            for leaked in ["signal-test.example", "192.0.2.77", "6443", "open"] {
                assert!(!line.contains(leaked), "{line} carries {leaked}");
            }
        }
    }
}
