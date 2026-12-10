//! The network worker's late-answer (#4965) and packet-drop (#7479) reports,
//! which reach the runner on the worker's control socket while the VM runs
//! (`super::worker_frames`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::SystemTime;

use super::RunningVm;
use crate::broker_control::RefusalTransport;
use crate::network_session::WorkerDropReason;
#[cfg(any(target_os = "linux", test))]
use crate::network_session::WorkerDropTotal;
use crate::network_worker::{LateStatusFrame, WorkerDropFrame};

/// Egress refused because the egress broker is past its deadline: how many
/// requests it refused in all, and since when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EgressUnavailable {
    pub(crate) late_answers: u64,
    pub(crate) since: SystemTime,
}

#[derive(Debug, Default)]
struct WorkerEgressState {
    unavailable: Option<EgressUnavailable>,
    drops: BTreeMap<(WorkerDropReason, RefusalTransport), u64>,
}

/// The worker's latest reports, written by the ingress forwarder that reads
/// the control socket and read by `info` and the pod runtime's egress signal.
#[derive(Clone, Debug, Default)]
pub(crate) struct EgressStatusCell(Arc<StdMutex<WorkerEgressState>>);

impl EgressStatusCell {
    pub(crate) fn unavailable(&self) -> Option<EgressUnavailable> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unavailable
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn drop_totals(&self) -> Vec<WorkerDropTotal> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drops
            .iter()
            .map(|(&(reason, transport), &count)| WorkerDropTotal {
                reason,
                transport,
                count,
            })
            .collect()
    }

    /// Takes the worker's late-answer report `frame`: refusing since the time
    /// it gives, or answered again.
    pub(super) fn record(&self, frame: LateStatusFrame) {
        let unavailable = frame.refusing_for.map(|refusing| {
            let now = SystemTime::now();
            EgressUnavailable {
                late_answers: frame.late_answers,
                since: now.checked_sub(refusing).unwrap_or(now),
            }
        });
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unavailable = unavailable;
    }

    /// Records a monotonic packet-drop count from the worker; fails closed if
    /// a slot's cumulative count ever shrinks.
    pub(super) fn record_drop(&self, frame: WorkerDropFrame) -> Result<(), ()> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = state
            .drops
            .entry((frame.reason, frame.transport))
            .or_default();
        if frame.count < *entry {
            return Err(());
        }
        *entry = frame.count;
        Ok(())
    }
}

impl RunningVm {
    /// Whether this VM's egress broker is past its deadline, as its network
    /// worker last reported.
    pub(crate) fn egress_unavailable(&self) -> Option<EgressUnavailable> {
        self.network_worker.as_ref()?.egress_status.unavailable()
    }

    /// Cumulative guest packets dropped by this VM's network worker before
    /// consulting the broker.
    #[cfg(target_os = "linux")]
    pub(crate) fn worker_drop_totals(&self) -> Vec<WorkerDropTotal> {
        self.network_worker
            .as_ref()
            .map(|worker| worker.egress_status.drop_totals())
            .unwrap_or_default()
    }
}
