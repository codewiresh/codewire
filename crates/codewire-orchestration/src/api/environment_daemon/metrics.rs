//! Live and buffered Sandbox usage metrics streaming (#7012, `SPEC.md`
//! "Sandbox usage metrics").
//!
//! Opens `DaemonService.StreamMetrics` for an authorized running Sandbox,
//! attaches authoritative resource limits from the environment row, and emits
//! 15-second heartbeats. Never opens a daemon channel for a suspended Sandbox,
//! so observing metrics never wakes a suspended VM (`docs/dev/IDLE-STOP.md`).

use std::time::Duration;

use buffa::EnumValue;
use buffa_types::Timestamp;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use super::session_client::daemon_channel;
use super::{ApiState, DaemonRequestBudget, authorize, huma_error};
use crate::api::environments::{require_environment_access, require_org_member};
use crate::api::proxy::resolve_running_target;
use crate::sandbox::template::{
    RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_STANDARD,
};

const METRICS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const MIB_BYTES: u64 = 1024 * 1024;
const GIB_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, sqlx::FromRow)]
struct MetricsTargetRow {
    state: String,
    runtime_profile: String,
    suspended: bool,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetricsWindowChoice {
    Last15m,
    Last1h,
    Last6h,
    Last24h,
    Last7d,
}

impl MetricsWindowChoice {
    pub(crate) fn from_proto(value: EnumValue<proto::EnvironmentMetricsWindow>) -> Self {
        match value.as_known() {
            Some(proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H) => Self::Last1h,
            Some(proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H) => Self::Last6h,
            Some(proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_24H) => Self::Last24h,
            Some(proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_7D) => Self::Last7d,
            _ => Self::Last15m,
        }
    }

    fn to_daemon(self) -> daemon_v1::MetricsWindow {
        match self {
            Self::Last15m => daemon_v1::MetricsWindow::MetricsWindow15m,
            Self::Last1h => daemon_v1::MetricsWindow::MetricsWindow1h,
            Self::Last6h => daemon_v1::MetricsWindow::MetricsWindow6h,
            Self::Last24h => daemon_v1::MetricsWindow::MetricsWindow24h,
            Self::Last7d => daemon_v1::MetricsWindow::MetricsWindow7d,
        }
    }
}

/// VM profiles run a dedicated guest kernel whose `/proc/stat` and
/// `/proc/meminfo` cover the whole Sandbox (including sibling Docker
/// containers). Non-VM profiles (`gvisor`, `runc`, `none`) scope metrics to the
/// workspace cgroup first.
pub(crate) fn uses_guest_kernel_metrics(runtime_profile: &str) -> bool {
    matches!(
        runtime_profile.trim(),
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_COMMODITY | RUNTIME_PROFILE_CONFIDENTIAL
    )
}

fn map_daemon_window(raw: i32) -> EnumValue<proto::EnvironmentMetricsWindow> {
    let known = match daemon_v1::MetricsWindow::try_from(raw) {
        Ok(daemon_v1::MetricsWindow::MetricsWindow1h) => {
            proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H
        }
        Ok(daemon_v1::MetricsWindow::MetricsWindow6h) => {
            proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H
        }
        Ok(daemon_v1::MetricsWindow::MetricsWindow24h) => {
            proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_24H
        }
        Ok(daemon_v1::MetricsWindow::MetricsWindow7d) => {
            proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_7D
        }
        _ => proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_15M,
    };
    EnumValue::Known(known)
}

fn map_sample(sample: daemon_v1::MetricsSample) -> proto::EnvironmentMetricsSample {
    proto::EnvironmentMetricsSample {
        timestamp_ms: sample.timestamp_ms,
        cpu_millicores: sample.cpu_millicores,
        memory_used_bytes: sample.memory_used_bytes,
        memory_total_bytes: sample.memory_total_bytes,
        disk_used_bytes: sample.disk_used_bytes,
        disk_total_bytes: sample.disk_total_bytes,
        net_rx_bytes_per_sec: sample.net_rx_bytes_per_sec,
        net_tx_bytes_per_sec: sample.net_tx_bytes_per_sec,
        ..Default::default()
    }
}

fn status_response(state: &str) -> proto::StreamEnvironmentMetricsResponse {
    proto::StreamEnvironmentMetricsResponse {
        event: Some(proto::stream_environment_metrics_response::Event::Status(
            Box::new(proto::EnvironmentMetricsStatus {
                state: state.to_owned(),
                ..Default::default()
            }),
        )),
        ..Default::default()
    }
}

fn heartbeat_response() -> proto::StreamEnvironmentMetricsResponse {
    let now = OffsetDateTime::now_utc();
    let nanos = i32::try_from(now.nanosecond()).unwrap_or(0);
    proto::StreamEnvironmentMetricsResponse {
        event: Some(
            proto::stream_environment_metrics_response::Event::Heartbeat(Box::new(
                proto::StreamHeartbeat {
                    sent_at: Some(Timestamp::from_unix(now.unix_timestamp(), nanos)).into(),
                    ..Default::default()
                },
            )),
        ),
        ..Default::default()
    }
}

fn one_status_stream(
    state: &'static str,
) -> mpsc::Receiver<AppResult<proto::StreamEnvironmentMetricsResponse>> {
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(Ok(status_response(state)));
    rx
}

/// Opens a server-streaming channel of usage metrics for `environment_id`.
pub(crate) async fn open_environment_metrics_stream(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    window: MetricsWindowChoice,
) -> AppResult<mpsc::Receiver<AppResult<proto::StreamEnvironmentMetricsResponse>>> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        environment_id,
        org_id,
        "viewer",
        "access denied",
    )
    .await?;

    let row: Option<MetricsTargetRow> = sqlx::query_as(
        r#"SELECT state, runtime_profile, suspended_at IS NOT NULL AS suspended,
                  cpu_millicores, memory_mb, disk_gb
           FROM environments
           WHERE id = $1 AND org_id = $2"#,
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        return Err(AppError::NotFound("environment not found".into()));
    };

    // Never open a daemon channel for a suspended Sandbox: touching the daemon
    // would wake the VM (`docs/dev/IDLE-STOP.md`).
    if row.suspended {
        return Ok(one_status_stream("paused"));
    }
    if row.state != "running" {
        return Ok(one_status_stream("stopped"));
    }

    let target = resolve_running_target(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    let (channel, token) = daemon_channel(state, &target, DaemonRequestBudget::Stream).await?;
    let mut client = daemon_v1::daemon_service_client::DaemonServiceClient::new(channel);
    let request = daemon_v1::StreamMetricsRequest {
        window: window.to_daemon() as i32,
        include_guest_metrics: uses_guest_kernel_metrics(&row.runtime_profile),
    };
    let mut daemon_stream = match client.stream_metrics(authorize(request, &token)?).await {
        Ok(response) => response.into_inner(),
        Err(status) if status.code() == tonic::Code::Unimplemented => {
            return Ok(one_status_stream("unsupported"));
        }
        Err(status) => {
            return Err(AppError::Upstream(
                format!("environment metrics stream failed: {}", status.message()).into(),
            ));
        }
    };

    let cpu_limit_millicores = u32::try_from(row.cpu_millicores.max(0)).unwrap_or(0);
    let memory_limit_bytes = u64::try_from(row.memory_mb.max(0))
        .unwrap_or(0)
        .saturating_mul(MIB_BYTES);
    let disk_limit_bytes = u64::try_from(row.disk_gb.max(0))
        .unwrap_or(0)
        .saturating_mul(GIB_BYTES);

    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(METRICS_HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        heartbeat.tick().await;
        loop {
            let next = tokio::select! {
                () = tx.closed() => return,
                _ = heartbeat.tick() => {
                    if tx.send(Ok(heartbeat_response())).await.is_err() {
                        return;
                    }
                    continue;
                }
                msg = daemon_stream.message() => msg,
            };
            match next {
                Ok(Some(msg)) => {
                    let mapped = match msg.event {
                        Some(daemon_v1::stream_metrics_response::Event::Snapshot(snap)) => {
                            proto::StreamEnvironmentMetricsResponse {
                                event: Some(
                                    proto::stream_environment_metrics_response::Event::Snapshot(
                                        Box::new(proto::EnvironmentMetricsSnapshot {
                                            window: map_daemon_window(snap.window),
                                            interval_seconds: snap.interval_seconds,
                                            cpu_limit_millicores,
                                            memory_limit_bytes,
                                            disk_limit_bytes,
                                            samples: snap
                                                .samples
                                                .into_iter()
                                                .map(map_sample)
                                                .collect(),
                                            ..Default::default()
                                        }),
                                    ),
                                ),
                                ..Default::default()
                            }
                        }
                        Some(daemon_v1::stream_metrics_response::Event::Sample(sample)) => {
                            proto::StreamEnvironmentMetricsResponse {
                                event: Some(
                                    proto::stream_environment_metrics_response::Event::Sample(
                                        Box::new(map_sample(sample)),
                                    ),
                                ),
                                ..Default::default()
                            }
                        }
                        None => continue,
                    };
                    if tx.send(Ok(mapped)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(status) => {
                    // Best-effort error frame before closing the channel.
                    let _ = tx
                        .send(Err(AppError::Upstream(
                            format!("environment metrics stream ended: {}", status.message())
                                .into(),
                        )))
                        .await;
                    return;
                }
            }
        }
    });

    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_guest_kernel_metrics_only_for_vm_profiles() {
        assert!(uses_guest_kernel_metrics("standard"));
        assert!(uses_guest_kernel_metrics("commodity"));
        assert!(uses_guest_kernel_metrics("confidential"));
        assert!(!uses_guest_kernel_metrics("gvisor"));
        assert!(!uses_guest_kernel_metrics("runc"));
        assert!(!uses_guest_kernel_metrics("none"));
    }

    #[test]
    fn maps_windows_round_trip() {
        assert_eq!(
            MetricsWindowChoice::from_proto(EnumValue::Known(
                proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H
            )),
            MetricsWindowChoice::Last1h
        );
        assert_eq!(
            MetricsWindowChoice::from_proto(EnumValue::Known(
                proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H
            )),
            MetricsWindowChoice::Last6h
        );
        assert_eq!(
            MetricsWindowChoice::from_proto(EnumValue::Known(
                proto::EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_UNSPECIFIED
            )),
            MetricsWindowChoice::Last15m
        );
    }
}
