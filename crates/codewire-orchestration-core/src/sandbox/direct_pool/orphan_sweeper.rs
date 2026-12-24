//! Partition-safe orphan sweeper for execution-cell `warm_pool_slots` (#7669).
//!
//! Because `cell-pool-db` has no foreign key to EU's `public.environments(id)`,
//! a `leased` warm-pool slot keeps its `leased_environment_id` until either
//! `Destroy` removes it or this sweeper confirms with EU via
//! `CellControlService.LookupEnvironmentExistence` that the environment is
//! gone or terminally failed.
//!
//! **Fail-closed invariant:** if EU is unreachable or returns *any* error
//! (transport, timeout, `Unavailable`, auth, or internal), this sweeper skips
//! reaping completely so running US sandboxes survive transatlantic cuts with
//! zero Pod evictions.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::cell_control::{CellControlClient, CellEnvironmentExistence, MAX_EXISTENCE_LOOKUP_IDS};

use super::store::WarmPoolSlotRow;

/// Minimum age a `leased` slot must reach before the execution-cell orphan
/// sweeper queries EU `CellControlService` about its owning environment.
pub const CELL_ORPHAN_SWEEP_GRACE: Duration = Duration::from_secs(5 * 60);

/// Evaluates `stale_slots` (already filtered to `state = 'leased'` older than
/// [`CELL_ORPHAN_SWEEP_GRACE`]) against EU `CellControlService` and returns
/// only the slots EU **authoritatively** reports as `NotFound`,
/// `TerminalDestroyed`, or `TerminalFailed`.
///
/// Any error from `cell_control` fails closed and returns an empty `Vec`.
pub async fn select_orphan_leased_slots(
    stale_slots: &[WarmPoolSlotRow],
    cell_control: &dyn CellControlClient,
) -> Vec<WarmPoolSlotRow> {
    let mut env_ids: Vec<String> = Vec::new();
    for slot in stale_slots {
        if let Some(env_id) = slot
            .leased_environment_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            env_ids.push(env_id.to_owned());
        }
    }
    if env_ids.is_empty() {
        return Vec::new();
    }

    let mut verdicts: BTreeMap<String, CellEnvironmentExistence> = BTreeMap::new();
    for chunk in env_ids.chunks(MAX_EXISTENCE_LOOKUP_IDS) {
        match cell_control.lookup_environment_existence(chunk).await {
            Ok(records) => {
                for record in records {
                    verdicts.insert(record.environment_id, record.existence);
                }
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    transient = error.is_transient_or_unreachable(),
                    batch_len = chunk.len(),
                    "cell orphan sweeper: EU existence lookup failed; failing closed and skipping sweep"
                );
                return Vec::new();
            }
        }
    }

    let mut orphans = Vec::new();
    for slot in stale_slots {
        let Some(env_id) = slot
            .leased_environment_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let Some(existence) = verdicts.get(env_id).copied() else {
            // Missing verdict in response: fail closed.
            continue;
        };
        match existence {
            CellEnvironmentExistence::NotFound
            | CellEnvironmentExistence::TerminalDestroyed
            | CellEnvironmentExistence::TerminalFailed => {
                orphans.push(slot.clone());
            }
            CellEnvironmentExistence::Active => {}
        }
    }
    orphans
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::cell_control::{
        CellControlError, CellEnvironmentState, CheckpointMetadataReport,
        EnvironmentExistenceRecord, EnvironmentStateOutcome, EnvironmentStateReport,
        SnapshotMetadataReport, UsageLedgerSample,
    };

    struct StubCellControl {
        response: Result<Vec<EnvironmentExistenceRecord>, CellControlError>,
    }

    #[async_trait]
    impl CellControlClient for StubCellControl {
        async fn report_environment_state(
            &self,
            _report: EnvironmentStateReport,
        ) -> Result<EnvironmentStateOutcome, CellControlError> {
            unreachable!("not used in orphan sweeper tests")
        }

        async fn lookup_environment_existence(
            &self,
            _environment_ids: &[String],
        ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError> {
            match &self.response {
                Ok(records) => Ok(records.clone()),
                Err(CellControlError::Unavailable(msg)) => {
                    Err(CellControlError::Unavailable(msg.clone()))
                }
                Err(CellControlError::Transport(msg)) => {
                    Err(CellControlError::Transport(msg.clone()))
                }
                Err(CellControlError::PermissionDenied) => Err(CellControlError::PermissionDenied),
                Err(CellControlError::Unauthenticated) => Err(CellControlError::Unauthenticated),
                Err(CellControlError::NotFound) => Err(CellControlError::NotFound),
                Err(CellControlError::InvalidArgument(msg)) => {
                    Err(CellControlError::InvalidArgument(msg.clone()))
                }
                Err(CellControlError::Internal(msg)) => {
                    Err(CellControlError::Internal(msg.clone()))
                }
            }
        }

        async fn report_snapshot_metadata(
            &self,
            _report: SnapshotMetadataReport,
        ) -> Result<bool, CellControlError> {
            unreachable!("not used in orphan sweeper tests")
        }

        async fn report_checkpoint_metadata(
            &self,
            _report: CheckpointMetadataReport,
        ) -> Result<bool, CellControlError> {
            unreachable!("not used in orphan sweeper tests")
        }

        async fn report_usage_ledger(
            &self,
            _samples: &[UsageLedgerSample],
        ) -> Result<u32, CellControlError> {
            unreachable!("not used in orphan sweeper tests")
        }
    }

    fn leased_slot(pod_uid: &str, env_id: &str) -> WarmPoolSlotRow {
        WarmPoolSlotRow {
            pod_uid: pod_uid.to_owned(),
            namespace: "sandboxes".to_owned(),
            pod_name: format!("cw-dpool-{env_id}"),
            pod_ip: "10.103.0.10".to_owned(),
            node_name: String::new(),
            pool_name: "cw-wpool-default".to_owned(),
            pool_revision: "a".repeat(64),
            rollout_family: String::new(),
            shape: "2000m-4096mi-20gi".to_owned(),
            runtime_profile: "standard".to_owned(),
            workspace_pvc_name: format!("cw-dpool-{env_id}-workspace"),
            workspace_pvc_uid: "11111111-1111-1111-1111-111111111111".to_owned(),
            storage_layout: "filesystem".to_owned(),
            state: "leased".to_owned(),
            daemon_parked_at: None,
            leased_environment_id: Some(env_id.to_owned()),
        }
    }

    #[tokio::test]
    async fn reaps_only_authoritative_not_found_and_terminal_slots() {
        let slots = vec![
            leased_slot("00000000-0000-0000-0000-000000000001", "env-active"),
            leased_slot("00000000-0000-0000-0000-000000000002", "env-not-found"),
            leased_slot("00000000-0000-0000-0000-000000000003", "env-destroyed"),
            leased_slot("00000000-0000-0000-0000-000000000004", "env-failed"),
            leased_slot("00000000-0000-0000-0000-000000000005", "env-omitted"),
        ];
        let stub = StubCellControl {
            response: Ok(vec![
                EnvironmentExistenceRecord {
                    environment_id: "env-active".to_owned(),
                    existence: CellEnvironmentExistence::Active,
                    state: Some(CellEnvironmentState::Running),
                    operation_generation: 2,
                },
                EnvironmentExistenceRecord {
                    environment_id: "env-not-found".to_owned(),
                    existence: CellEnvironmentExistence::NotFound,
                    state: None,
                    operation_generation: 0,
                },
                EnvironmentExistenceRecord {
                    environment_id: "env-destroyed".to_owned(),
                    existence: CellEnvironmentExistence::TerminalDestroyed,
                    state: Some(CellEnvironmentState::Destroyed),
                    operation_generation: 3,
                },
                EnvironmentExistenceRecord {
                    environment_id: "env-failed".to_owned(),
                    existence: CellEnvironmentExistence::TerminalFailed,
                    state: Some(CellEnvironmentState::BuildFailed),
                    operation_generation: 1,
                },
            ]),
        };

        let orphans = select_orphan_leased_slots(&slots, &stub).await;
        let orphan_ids: Vec<&str> = orphans
            .iter()
            .filter_map(|s| s.leased_environment_id.as_deref())
            .collect();
        assert_eq!(
            orphan_ids,
            vec!["env-not-found", "env-destroyed", "env-failed"]
        );
    }

    #[tokio::test]
    async fn fails_closed_on_eu_outage_and_transport_errors() {
        let slots = vec![leased_slot(
            "00000000-0000-0000-0000-000000000001",
            "env-running-during-cut",
        )];
        for err in [
            CellControlError::Unavailable("transatlantic link down".to_owned()),
            CellControlError::Transport("connection reset".to_owned()),
            CellControlError::PermissionDenied,
            CellControlError::Unauthenticated,
            CellControlError::Internal("eu db overloaded".to_owned()),
        ] {
            let stub = StubCellControl { response: Err(err) };
            let orphans = select_orphan_leased_slots(&slots, &stub).await;
            assert!(
                orphans.is_empty(),
                "orphan sweeper must fail closed and reap zero slots on any EU error"
            );
        }
    }
}
