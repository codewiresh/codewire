//! Hosted disk snapshot and fork RPCs for the Sandbox overflow menu (#6818).

use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    CreateEnvironmentRequest, CreateSnapshotRequest, DeleteSnapshotRequest, IsolationTier,
    ListSnapshotsRequest, Snapshot, SnapshotServiceClient, SnapshotState,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    environment_connect, organization_connect::past_time, state::AppState,
    transport::BrowserTransport,
};

const UNARY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SNAPSHOT_NAME_CHARS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) source_environment_id: String,
    pub(crate) state: &'static str,
    pub(crate) state_tone: &'static str,
    pub(crate) size_label: String,
    pub(crate) created: String,
    pub(crate) failure_reason: &'static str,
    pub(crate) is_ready: bool,
    pub(crate) is_capturing: bool,
    pub(crate) can_delete: bool,
}

fn snapshot_client(
    state: &AppState,
    cookie: HeaderValue,
) -> SnapshotServiceClient<BrowserTransport> {
    SnapshotServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(UNARY_TIMEOUT),
    )
}

/// Mirrors orchestration's snapshot name rule: one visible token starting with
/// an ASCII letter or digit, up to 128 letters, digits, dots, underscores or
/// hyphens.
pub(crate) fn valid_snapshot_name(name: &str) -> bool {
    let mut characters = name.chars();
    let starts = characters.next().is_some_and(|c| c.is_ascii_alphanumeric());
    starts
        && name.chars().count() <= MAX_SNAPSHOT_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub(crate) async fn list_snapshots(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<SnapshotRow>, ConnectError> {
    let response = snapshot_client(state, cookie)
        .list_snapshots(ListSnapshotsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let mut rows = response.snapshots;
    rows.sort_by_key(|snapshot| {
        std::cmp::Reverse(
            snapshot
                .created_at
                .as_option()
                .map(|created| (created.seconds, created.nanos)),
        )
    });
    Ok(rows.into_iter().map(snapshot_row).collect())
}

pub(crate) async fn create_snapshot(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
    name: String,
) -> Result<SnapshotRow, ConnectError> {
    let response = snapshot_client(state, cookie)
        .create_snapshot(CreateSnapshotRequest {
            org_id,
            environment_id,
            name,
            ..Default::default()
        })
        .await?
        .into_owned();
    let snapshot = response
        .snapshot
        .into_option()
        .ok_or_else(|| ConnectError::internal("snapshot creation omitted its snapshot"))?;
    Ok(snapshot_row(snapshot))
}

pub(crate) async fn delete_snapshot(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    snapshot_id: String,
) -> Result<(), ConnectError> {
    snapshot_client(state, cookie)
        .delete_snapshot(DeleteSnapshotRequest {
            org_id,
            snapshot_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Creates a new `standard` Sandbox forked from a ready hosted disk snapshot.
/// Leaving `resources.disk_gib` unset lets orchestration fit the disk to the
/// snapshot's size automatically (#6276).
pub(crate) async fn fork_from_snapshot(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    snapshot_id: String,
    name: Option<String>,
) -> Result<String, ConnectError> {
    let request = CreateEnvironmentRequest {
        org_id,
        name: name.filter(|value| !value.is_empty()),
        isolation_tier: IsolationTier::Standard.into(),
        project_spec: Some(codewire_project_proto::to_proto(
            codewire_project::ProjectSpec::default(),
        ))
        .into(),
        source_snapshot_id: snapshot_id,
        request_id: uuid::Uuid::new_v4().simple().to_string(),
        ..Default::default()
    };
    environment_connect::create_environment(state, cookie, request).await
}

pub(crate) fn snapshot_row(snapshot: Snapshot) -> SnapshotRow {
    let (state, state_tone, is_ready, is_capturing, can_delete) = match snapshot.state.as_known() {
        Some(SnapshotState::Ready) => ("ready", "success", true, false, true),
        Some(SnapshotState::Capturing) => ("capturing", "warning", false, true, false),
        Some(SnapshotState::Failed) => ("failed", "danger", false, false, true),
        Some(SnapshotState::Deleting) => ("deleting", "warning", false, false, false),
        _ => ("unknown", "neutral", false, false, false),
    };
    let failure_reason = match snapshot.failure_code.as_deref() {
        Some("environment_not_stopped") => "Sandbox was not stopped during capture.",
        Some("clearing_failed") => "Delivered sign-ins could not be cleared.",
        Some("capture_failed") => "Disk capture failed.",
        Some(_) => "Snapshot capture failed.",
        None => "",
    };
    SnapshotRow {
        id: snapshot.id,
        name: snapshot.name,
        source_environment_id: snapshot.source_environment_id,
        state,
        state_tone,
        size_label: snapshot
            .size_bytes
            .filter(|bytes| *bytes > 0)
            .map(format_size_bytes)
            .unwrap_or_default(),
        created: snapshot
            .created_at
            .into_option()
            .map(|timestamp| past_time(timestamp.seconds))
            .unwrap_or_else(|| "—".to_owned()),
        failure_reason,
        is_ready,
        is_capturing,
        can_delete,
    }
}

fn format_size_bytes(bytes: i64) -> String {
    let Ok(bytes) = u64::try_from(bytes) else {
        return String::new();
    };
    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
    if bytes >= GIB {
        format!("{} GiB", bytes.div_ceil(GIB))
    } else if bytes >= MIB {
        format!("{} MiB", bytes.div_ceil(MIB))
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_snapshot_names_match_backend_contract() {
        for valid in ["snap-1", "a", "0_test.v2", "before-upgrade"] {
            assert!(valid_snapshot_name(valid), "{valid}");
        }
        let max_len = "a".repeat(128);
        assert!(valid_snapshot_name(&max_len));
        let too_long = "a".repeat(129);
        for invalid in [
            "",
            " ",
            "-leading-dash",
            ".hidden",
            "_under",
            "has space",
            "slash/name",
            &too_long,
        ] {
            assert!(!valid_snapshot_name(invalid), "{invalid}");
        }
    }

    #[test]
    fn snapshot_row_maps_states_sizes_and_failure_reasons() {
        let ready = snapshot_row(Snapshot {
            id: "snap-1".into(),
            name: "before-refactor".into(),
            source_environment_id: "env-1".into(),
            state: SnapshotState::Ready.into(),
            size_bytes: Some(10 * (1 << 30)),
            ..Default::default()
        });
        assert!(ready.is_ready);
        assert!(ready.can_delete);
        assert_eq!(ready.state, "ready");
        assert_eq!(ready.state_tone, "success");
        assert_eq!(ready.size_label, "10 GiB");

        let capturing = snapshot_row(Snapshot {
            id: "snap-2".into(),
            name: "in-progress".into(),
            state: SnapshotState::Capturing.into(),
            ..Default::default()
        });
        assert!(capturing.is_capturing);
        assert!(!capturing.is_ready);
        assert!(!capturing.can_delete);

        let failed = snapshot_row(Snapshot {
            id: "snap-3".into(),
            name: "bad".into(),
            state: SnapshotState::Failed.into(),
            failure_code: Some("clearing_failed".into()),
            ..Default::default()
        });
        assert!(!failed.is_ready);
        assert!(failed.can_delete);
        assert_eq!(
            failed.failure_reason,
            "Delivered sign-ins could not be cleared."
        );
    }
}
