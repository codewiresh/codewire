//! Fixed 24-byte control frames reporting monotonic network-worker packet
//! drops to the runner (`SPEC.md` "Boundary signals", #7479).
//!
//! Each frame shares the 24-byte control record size ([`LATE_STATUS_FRAME_LEN`])
//! used on the worker's post-ready control socket, distinguished by
//! [`DROP_STATUS_MAGIC`], and carries one `(reason, transport)` slot's
//! cumulative drop count. Reports are throttled to at most one batch per
//! [`DROP_STATUS_INTERVAL`].

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::time::Instant;

use crate::broker_control::RefusalTransport;
use crate::network_session::{WorkerDropReason, WorkerDropTotal};

use super::LATE_STATUS_FRAME_LEN;

pub(super) const DROP_STATUS_INTERVAL: Duration = Duration::from_secs(1);
const DROP_STATUS_MAGIC: &[u8; 8] = b"CWNETWD1";
pub(crate) const DROP_STATUS_FRAME_LEN: usize = LATE_STATUS_FRAME_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkerDropFrame {
    pub(crate) reason: WorkerDropReason,
    pub(crate) transport: RefusalTransport,
    pub(crate) count: u64,
}

impl WorkerDropFrame {
    pub(crate) fn encode(self) -> [u8; DROP_STATUS_FRAME_LEN] {
        let mut frame = [0_u8; DROP_STATUS_FRAME_LEN];
        frame[..8].copy_from_slice(DROP_STATUS_MAGIC);
        frame[8] = self.reason.wire_code();
        frame[9] = encode_transport(self.transport);
        frame[16..24].copy_from_slice(&self.count.to_be_bytes());
        frame
    }

    /// Decodes a valid, non-zero drop frame; returns `None` for any other
    /// magic or any malformed `CWNETWD1` payload so `WorkerFrames` fails
    /// closed.
    pub(crate) fn decode(bytes: &[u8; DROP_STATUS_FRAME_LEN]) -> Option<Self> {
        if &bytes[..8] != DROP_STATUS_MAGIC || bytes[10..16] != [0_u8; 6] {
            return None;
        }
        let reason = WorkerDropReason::from_wire_code(bytes[8])?;
        let transport = decode_transport(bytes[9])?;
        if !reason.accepts_transport(transport) {
            return None;
        }
        let count = u64::from_be_bytes(bytes[16..24].try_into().ok()?);
        if count == 0 {
            return None;
        }
        Some(Self {
            reason,
            transport,
            count,
        })
    }
}

const fn encode_transport(transport: RefusalTransport) -> u8 {
    match transport {
        RefusalTransport::Dns => 0,
        RefusalTransport::Tcp => 1,
        RefusalTransport::Udp => 2,
    }
}

const fn decode_transport(code: u8) -> Option<RefusalTransport> {
    match code {
        0 => Some(RefusalTransport::Dns),
        1 => Some(RefusalTransport::Tcp),
        2 => Some(RefusalTransport::Udp),
        _ => None,
    }
}

/// What the worker last reported for each drop slot, and when the next batch
/// may go out.
#[derive(Debug, Default)]
pub(super) struct DropReport {
    sent: BTreeMap<(WorkerDropReason, RefusalTransport), u64>,
    next_frame: Option<Instant>,
}

impl DropReport {
    pub(super) fn due(&self, now: Instant) -> Instant {
        self.next_frame.map_or(now, |next| next.max(now))
    }

    pub(super) fn next(
        &mut self,
        totals: &[WorkerDropTotal],
        now: Instant,
    ) -> Vec<WorkerDropFrame> {
        let mut frames = Vec::new();
        for total in totals {
            let sent = self
                .sent
                .entry((total.reason, total.transport))
                .or_default();
            if total.count <= *sent {
                continue;
            }
            *sent = total.count;
            frames.push(WorkerDropFrame {
                reason: total.reason,
                transport: total.transport,
                count: total.count,
            });
        }
        if !frames.is_empty() {
            self.next_frame = Some(now + DROP_STATUS_INTERVAL);
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_drop_frames_round_trip_and_invalid_combinations_fail_decode() {
        for (reason, transport) in [
            (WorkerDropReason::SpoofedSource, RefusalTransport::Dns),
            (WorkerDropReason::SpoofedSource, RefusalTransport::Tcp),
            (WorkerDropReason::SpoofedSource, RefusalTransport::Udp),
            (WorkerDropReason::DnsLimit, RefusalTransport::Dns),
            (WorkerDropReason::DialLimit, RefusalTransport::Tcp),
        ] {
            let frame = WorkerDropFrame {
                reason,
                transport,
                count: 42,
            };
            assert_eq!(WorkerDropFrame::decode(&frame.encode()), Some(frame));
        }

        // Zero count is invalid.
        let zero = WorkerDropFrame {
            reason: WorkerDropReason::DnsLimit,
            transport: RefusalTransport::Dns,
            count: 0,
        }
        .encode();
        assert_eq!(WorkerDropFrame::decode(&zero), None);

        // Non-zero reserved padding is invalid.
        let mut padded = WorkerDropFrame {
            reason: WorkerDropReason::DnsLimit,
            transport: RefusalTransport::Dns,
            count: 1,
        }
        .encode();
        padded[12] = 1;
        assert_eq!(WorkerDropFrame::decode(&padded), None);

        // Mismatched reason and transport (DnsLimit on Tcp) is invalid.
        let mut mismatched = WorkerDropFrame {
            reason: WorkerDropReason::DnsLimit,
            transport: RefusalTransport::Dns,
            count: 1,
        }
        .encode();
        mismatched[9] = encode_transport(RefusalTransport::Tcp);
        assert_eq!(WorkerDropFrame::decode(&mismatched), None);
    }

    #[test]
    fn drop_report_emits_only_growth_and_spaces_batches_by_one_second() {
        let start = Instant::now();
        let mut report = DropReport::default();
        assert_eq!(report.due(start), start);

        let initial = [WorkerDropTotal {
            reason: WorkerDropReason::SpoofedSource,
            transport: RefusalTransport::Udp,
            count: 3,
        }];
        assert_eq!(
            report.next(&initial, start),
            vec![WorkerDropFrame {
                reason: WorkerDropReason::SpoofedSource,
                transport: RefusalTransport::Udp,
                count: 3,
            }]
        );
        let soon = start + Duration::from_millis(250);
        assert_eq!(report.due(soon), start + DROP_STATUS_INTERVAL);
        assert!(report.next(&initial, soon).is_empty());
    }
}
