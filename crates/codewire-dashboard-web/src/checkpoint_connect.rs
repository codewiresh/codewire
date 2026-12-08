//! Hosted per-Sandbox VM checkpoint RPCs (#6819).

use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointServiceClient, CheckpointState,
    CreateCheckpointRequest, DeleteCheckpointRequest, ListCheckpointsRequest,
    RestoreCheckpointRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{organization_connect::past_time, state::AppState, transport::BrowserTransport};

const UNARY_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CHECKPOINTS_PER_SANDBOX: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckpointRow {
    pub(crate) id: String,
    pub(crate) environment_id: String,
    pub(crate) name: String,
    pub(crate) state: &'static str,
    pub(crate) state_tone: &'static str,
    pub(crate) size_label: String,
    pub(crate) memory_label: String,
    pub(crate) restorable_live: bool,
    pub(crate) live_restore_unavailable_copy: &'static str,
    pub(crate) created: String,
    pub(crate) created_iso: String,
    pub(crate) failure_reason: &'static str,
    pub(crate) is_ready: bool,
    pub(crate) is_capturing: bool,
    pub(crate) is_deleting: bool,
    pub(crate) can_restore: bool,
    pub(crate) can_delete: bool,
}

fn checkpoint_client(
    state: &AppState,
    cookie: HeaderValue,
) -> CheckpointServiceClient<BrowserTransport> {
    CheckpointServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(UNARY_TIMEOUT),
    )
}

/// Mirrors orchestration's checkpoint name rule (identical to snapshots):
/// starts with an ASCII letter or digit, up to 128 letters, digits, dots,
/// underscores, or hyphens.
pub(crate) fn valid_checkpoint_name(name: &str) -> bool {
    crate::snapshot_connect::valid_snapshot_name(name)
}

pub(crate) async fn list_checkpoints(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
) -> Result<Vec<CheckpointRow>, ConnectError> {
    let response = checkpoint_client(state, cookie)
        .list_checkpoints(ListCheckpointsRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let mut rows = response.checkpoints;
    rows.sort_by_key(|checkpoint| {
        std::cmp::Reverse(
            checkpoint
                .created_at
                .as_option()
                .map(|created| (created.seconds, created.nanos)),
        )
    });
    Ok(rows.into_iter().map(checkpoint_row).collect())
}

pub(crate) async fn create_checkpoint(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
    name: String,
) -> Result<CheckpointRow, ConnectError> {
    let response = checkpoint_client(state, cookie)
        .create_checkpoint(CreateCheckpointRequest {
            org_id,
            environment_id,
            name,
            ..Default::default()
        })
        .await?
        .into_owned();
    let checkpoint = response
        .checkpoint
        .into_option()
        .ok_or_else(|| ConnectError::internal("checkpoint creation omitted its checkpoint"))?;
    Ok(checkpoint_row(checkpoint))
}

pub(crate) async fn restore_checkpoint(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
    checkpoint_id: String,
    confirm_discard_state: bool,
    allow_cold_fallback: bool,
) -> Result<CheckpointRestoreOperation, ConnectError> {
    let response = checkpoint_client(state, cookie)
        .restore_checkpoint(RestoreCheckpointRequest {
            org_id,
            environment_id,
            checkpoint_id,
            confirm_discard_state,
            allow_cold_fallback,
            ..Default::default()
        })
        .await?
        .into_owned();
    response
        .operation
        .into_option()
        .ok_or_else(|| ConnectError::internal("checkpoint restore omitted its operation"))
}

pub(crate) async fn delete_checkpoint(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
    checkpoint_id: String,
) -> Result<(), ConnectError> {
    checkpoint_client(state, cookie)
        .delete_checkpoint(DeleteCheckpointRequest {
            org_id,
            environment_id,
            checkpoint_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) fn checkpoint_row(checkpoint: Checkpoint) -> CheckpointRow {
    let (state, state_tone, is_ready, is_capturing, is_deleting, can_restore, can_delete) =
        match checkpoint.state.as_known() {
            Some(CheckpointState::Ready) => ("ready", "success", true, false, false, true, true),
            Some(CheckpointState::Capturing) => {
                ("capturing", "warning", false, true, false, false, false)
            }
            Some(CheckpointState::Failed) => ("failed", "danger", false, false, false, false, true),
            Some(CheckpointState::Deleting) => {
                ("deleting", "warning", false, false, true, false, false)
            }
            _ => ("unknown", "neutral", false, false, false, false, false),
        };
    let failure_reason = match checkpoint.failure_code.as_deref() {
        Some("environment_not_checkpointable") => "Sandbox could not be checkpointed.",
        Some("live_checkpoint_unavailable") => "Live VM checkpoint was unavailable during capture.",
        Some("clearing_failed") => "Checkpoint verification failed.",
        Some("capture_failed") => "Checkpoint capture failed.",
        Some(_) => "Checkpoint capture failed.",
        None => "",
    };
    let live = checkpoint.live_checkpoint.as_option();
    let memory_label = live
        .map(|meta| meta.memory_bytes)
        .filter(|bytes| *bytes > 0)
        .map(format_size_u64)
        .unwrap_or_default();
    let restorable_live = live.is_some_and(|meta| meta.restorable_live);
    let live_restore_unavailable_copy = if !is_ready || restorable_live {
        ""
    } else {
        match live
            .map(|meta| meta.live_restore_unavailable_reason.as_str())
            .unwrap_or("")
        {
            "runtime_image_digest_mismatch" => {
                "Runtime upgraded since capture; requires cold disk boot fallback."
            }
            "standard_runtime_unavailable" => {
                "Standard live restore is unavailable; requires cold disk boot fallback."
            }
            _ => "Live memory restore unavailable; requires cold disk boot fallback.",
        }
    };
    let created_seconds = checkpoint
        .created_at
        .as_option()
        .map(|timestamp| timestamp.seconds);
    let created = created_seconds
        .map(past_time)
        .unwrap_or_else(|| "—".to_owned());
    let created_iso = created_seconds
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default();
    CheckpointRow {
        id: checkpoint.id,
        environment_id: checkpoint.environment_id,
        name: checkpoint.name,
        state,
        state_tone,
        size_label: checkpoint
            .size_bytes
            .and_then(|bytes| u64::try_from(bytes).ok())
            .filter(|bytes| *bytes > 0)
            .map(format_size_u64)
            .unwrap_or_default(),
        memory_label,
        restorable_live,
        live_restore_unavailable_copy,
        created,
        created_iso,
        failure_reason,
        is_ready,
        is_capturing,
        is_deleting,
        can_restore,
        can_delete,
    }
}

fn format_size_u64(bytes: u64) -> String {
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
    use codewire_proto::codewire::v1::SnapshotLiveCheckpoint;

    use super::*;

    #[test]
    fn checkpoint_row_maps_live_metadata_states_and_fallback_reasons() {
        let ready_live = checkpoint_row(Checkpoint {
            id: "ckpt-1".into(),
            environment_id: "env-1".into(),
            name: "before-migration".into(),
            state: CheckpointState::Ready.into(),
            size_bytes: Some(20 * (1 << 30)),
            live_checkpoint: Some(SnapshotLiveCheckpoint {
                memory_bytes: 8 * (1 << 30),
                vcpu_count: 2,
                memory_mib: 8192,
                disk_gib: 20,
                restorable_live: true,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        assert!(ready_live.is_ready);
        assert!(ready_live.can_restore);
        assert!(ready_live.can_delete);
        assert!(ready_live.restorable_live);
        assert_eq!(ready_live.size_label, "20 GiB");
        assert_eq!(ready_live.memory_label, "8 GiB");
        assert_eq!(ready_live.live_restore_unavailable_copy, "");

        let cold_only = checkpoint_row(Checkpoint {
            id: "ckpt-2".into(),
            environment_id: "env-1".into(),
            name: "older-runtime".into(),
            state: CheckpointState::Ready.into(),
            size_bytes: Some(20 * (1 << 30)),
            live_checkpoint: Some(SnapshotLiveCheckpoint {
                memory_bytes: 4 * (1 << 30),
                restorable_live: false,
                live_restore_unavailable_reason: "runtime_image_digest_mismatch".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        assert!(cold_only.can_restore);
        assert!(!cold_only.restorable_live);
        assert!(
            cold_only
                .live_restore_unavailable_copy
                .contains("Runtime upgraded")
        );

        let capturing = checkpoint_row(Checkpoint {
            id: "ckpt-3".into(),
            environment_id: "env-1".into(),
            name: "saving".into(),
            state: CheckpointState::Capturing.into(),
            ..Default::default()
        });
        assert!(capturing.is_capturing);
        assert!(!capturing.can_restore);
        assert!(!capturing.can_delete);

        let failed = checkpoint_row(Checkpoint {
            id: "ckpt-4".into(),
            environment_id: "env-1".into(),
            name: "broken".into(),
            state: CheckpointState::Failed.into(),
            failure_code: Some("live_checkpoint_unavailable".into()),
            ..Default::default()
        });
        assert!(!failed.can_restore);
        assert!(failed.can_delete);
        assert_eq!(
            failed.failure_reason,
            "Live VM checkpoint was unavailable during capture."
        );
    }
}
