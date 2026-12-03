//! Live and buffered Sandbox usage metrics SSE stream (#7012, `SPEC.md`
//! "Sandbox usage metrics").
//!
//! `GET /{slug}/{environment_id}/_events/metrics?window=15m|1h|6h` answers
//! with `text/event-stream` for the Sandbox page's native `EventSource`.
//!
//! - Authorizes the viewer's session, 2FA, organization membership, and
//!   Sandbox read access before committing to a stream.
//! - Never connects to a suspended Sandbox's daemon: returns one `status`
//!   event (`paused`) and closes so suspended VMs are never woken.
//! - Forwards only validated closed-shape JSON frames (`snapshot`, `sample`,
//!   `status`) and `: heartbeat` comments.

use std::{convert::Infallible, time::Duration};

use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use codewire_proto::codewire::v1::{
    EnvironmentMetricsSample, EnvironmentMetricsSnapshot, EnvironmentMetricsWindow,
    EnvironmentState, StreamEnvironmentMetricsResponse, stream_environment_metrics_response::Event,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};

use crate::{environment_connect, state::AppState};

/// Maximum lifetime of one SSE connection; the browser reconnects cleanly.
const STREAM_LIFETIME: Duration = Duration::from_secs(10 * 60);
const HEARTBEAT_FRAME: &str = ": heartbeat\n\n";

#[derive(Default, Deserialize)]
pub(super) struct MetricsQuery {
    #[serde(default)]
    window: String,
}

impl MetricsQuery {
    fn parsed_window(&self) -> Result<EnvironmentMetricsWindow, ()> {
        match self.window.as_str() {
            "" | "15m" => Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_15M),
            "1h" => Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H),
            "6h" => Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct SamplePayload {
    t: i64,
    cpu_millicores: u32,
    mem_used_bytes: u64,
    mem_total_bytes: u64,
    disk_used_bytes: u64,
    disk_total_bytes: u64,
    net_rx_bps: u64,
    net_tx_bps: u64,
}

impl From<&EnvironmentMetricsSample> for SamplePayload {
    fn from(sample: &EnvironmentMetricsSample) -> Self {
        Self {
            t: sample.timestamp_ms,
            cpu_millicores: sample.cpu_millicores,
            mem_used_bytes: sample.memory_used_bytes,
            mem_total_bytes: sample.memory_total_bytes,
            disk_used_bytes: sample.disk_used_bytes,
            disk_total_bytes: sample.disk_total_bytes,
            net_rx_bps: sample.net_rx_bytes_per_sec,
            net_tx_bps: sample.net_tx_bytes_per_sec,
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct SnapshotPayload {
    window: &'static str,
    interval_seconds: u32,
    cpu_limit_millicores: u32,
    mem_limit_bytes: u64,
    disk_limit_bytes: u64,
    samples: Vec<SamplePayload>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct StatusPayload {
    state: &'static str,
}

fn window_name(value: buffa::EnumValue<EnvironmentMetricsWindow>) -> &'static str {
    match value.as_known() {
        Some(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H) => "1h",
        Some(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H) => "6h",
        Some(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_24H) => "24h",
        Some(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_7D) => "7d",
        _ => "15m",
    }
}

fn sanitize_status(raw: &str) -> Option<&'static str> {
    match raw {
        "paused" => Some("paused"),
        "stopped" => Some("stopped"),
        "unsupported" => Some("unsupported"),
        _ => None,
    }
}

fn snapshot_frame(snapshot: &EnvironmentMetricsSnapshot) -> Option<Bytes> {
    let payload = SnapshotPayload {
        window: window_name(snapshot.window),
        interval_seconds: snapshot.interval_seconds,
        cpu_limit_millicores: snapshot.cpu_limit_millicores,
        mem_limit_bytes: snapshot.memory_limit_bytes,
        disk_limit_bytes: snapshot.disk_limit_bytes,
        samples: snapshot.samples.iter().map(SamplePayload::from).collect(),
    };
    let json = serde_json::to_string(&payload).ok()?;
    Some(Bytes::from(format!("event: snapshot\ndata: {json}\n\n")))
}

fn sample_frame(sample: &EnvironmentMetricsSample) -> Option<Bytes> {
    let json = serde_json::to_string(&SamplePayload::from(sample)).ok()?;
    Some(Bytes::from(format!("event: sample\ndata: {json}\n\n")))
}

fn status_frame(state: &'static str) -> Bytes {
    let json =
        serde_json::to_string(&StatusPayload { state }).expect("static status payload serializes");
    Bytes::from(format!("event: status\ndata: {json}\n\n"))
}

pub(super) fn frame(response: &StreamEnvironmentMetricsResponse) -> Option<Bytes> {
    match response.event.as_ref()? {
        Event::Snapshot(snapshot) => snapshot_frame(snapshot),
        Event::Sample(sample) => sample_frame(sample),
        Event::Status(status) => sanitize_status(&status.state).map(status_frame),
        Event::Heartbeat(_) => Some(Bytes::from_static(HEARTBEAT_FRAME.as_bytes())),
    }
}

fn http_status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn sse_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::VARY, "Cookie")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("x-accel-buffering", "no")
        .body(body)
        .expect("static sandbox metrics headers")
}

async fn relay(
    mut events: mpsc::Receiver<Result<StreamEnvironmentMetricsResponse, ConnectError>>,
    frames: mpsc::Sender<Bytes>,
) {
    loop {
        let next = tokio::select! {
            () = frames.closed() => return,
            event = events.recv() => event,
        };
        let Some(next) = next else { return };
        let response = match next {
            Ok(response) => response,
            Err(error) => {
                if error.code == ErrorCode::Unimplemented {
                    let _ = frames.send(status_frame("unsupported")).await;
                }
                return;
            }
        };
        let terminal = matches!(response.event.as_ref(), Some(Event::Status(_)));
        if let Some(bytes) = frame(&response)
            && frames.send(bytes).await.is_err()
        {
            return;
        }
        if terminal {
            return;
        }
    }
}

pub(super) async fn events(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    Query(query): Query<MetricsQuery>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || !super::terminal::canonical_environment_id(&environment_id)
    {
        return http_status(StatusCode::NOT_FOUND);
    }
    let Ok(window) = query.parsed_window() else {
        return http_status(StatusCode::BAD_REQUEST);
    };
    let continuation = super::terminal::terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match super::organization_governance::get_context(&state, &headers, &slug, &continuation)
            .await
        {
            Ok(context) => context,
            Err(response) => {
                return http_status(if response.status().is_redirection() {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                });
            }
        };

    // Check authorization and lifecycle state before opening a daemon-backed
    // stream so suspended or stopped Sandboxes answer cleanly without waking
    // a suspended VM (`docs/dev/IDLE-STOP.md`).
    match environment_connect::environment_data(
        &state,
        cookie.clone(),
        &organization.id,
        &environment_id,
    )
    .await
    {
        Ok(environment) if environment.id == environment_id => {
            if environment.suspended_at.is_set() {
                return sse_response(Body::from(status_frame("paused")));
            }
            if environment.state != EnvironmentState::ENVIRONMENT_STATE_RUNNING {
                return sse_response(Body::from(status_frame("stopped")));
            }
        }
        Ok(_) => return http_status(StatusCode::BAD_GATEWAY),
        Err(error) => {
            return http_status(match error.code {
                ErrorCode::Unauthenticated => StatusCode::UNAUTHORIZED,
                ErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
                ErrorCode::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            });
        }
    }

    let events = environment_connect::environment_metrics_events(
        &state,
        cookie,
        &organization.id,
        &environment_id,
        window,
    );
    let (frames, receiver) = mpsc::channel(32);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(STREAM_LIFETIME, relay(events, frames)).await;
    });
    sse_response(Body::from_stream(
        ReceiverStream::new(receiver).map(Ok::<Bytes, Infallible>),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_proto::codewire::v1::EnvironmentMetricsStatus;

    #[test]
    fn parses_allowed_windows_and_rejects_unknown_ones() {
        assert_eq!(
            MetricsQuery {
                window: String::new()
            }
            .parsed_window(),
            Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_15M)
        );
        assert_eq!(
            MetricsQuery {
                window: "1h".into()
            }
            .parsed_window(),
            Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H)
        );
        assert_eq!(
            MetricsQuery {
                window: "6h".into()
            }
            .parsed_window(),
            Ok(EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_6H)
        );
        assert!(
            MetricsQuery {
                window: "99d".into()
            }
            .parsed_window()
            .is_err()
        );
    }

    #[test]
    fn formats_closed_sse_frames_for_snapshot_sample_status_and_heartbeat() {
        let snap = StreamEnvironmentMetricsResponse {
            event: Some(Event::Snapshot(Box::new(EnvironmentMetricsSnapshot {
                window: buffa::EnumValue::Known(
                    EnvironmentMetricsWindow::ENVIRONMENT_METRICS_WINDOW_1H,
                ),
                interval_seconds: 15,
                cpu_limit_millicores: 2000,
                memory_limit_bytes: 4 * 1024 * 1024 * 1024,
                disk_limit_bytes: 20 * 1024 * 1024 * 1024,
                samples: vec![EnvironmentMetricsSample {
                    timestamp_ms: 1_700_000_000_000,
                    cpu_millicores: 500,
                    memory_used_bytes: 1_000_000,
                    memory_total_bytes: 4_000_000,
                    disk_used_bytes: 500_000,
                    disk_total_bytes: 2_000_000,
                    net_rx_bytes_per_sec: 1200,
                    net_tx_bytes_per_sec: 300,
                    ..Default::default()
                }],
                ..Default::default()
            }))),
            ..Default::default()
        };
        let rendered = String::from_utf8(frame(&snap).expect("snapshot").to_vec()).unwrap();
        assert!(rendered.starts_with("event: snapshot\ndata: "));
        assert!(rendered.contains("\"window\":\"1h\""));
        assert!(rendered.contains("\"cpuLimitMillicores\":2000"));
        assert!(rendered.contains("\"cpuMillicores\":500"));

        let paused = StreamEnvironmentMetricsResponse {
            event: Some(Event::Status(Box::new(EnvironmentMetricsStatus {
                state: "paused".into(),
                ..Default::default()
            }))),
            ..Default::default()
        };
        assert_eq!(
            frame(&paused).unwrap(),
            Bytes::from("event: status\ndata: {\"state\":\"paused\"}\n\n")
        );

        let unknown_status = StreamEnvironmentMetricsResponse {
            event: Some(Event::Status(Box::new(EnvironmentMetricsStatus {
                state: "unexpected".into(),
                ..Default::default()
            }))),
            ..Default::default()
        };
        assert!(frame(&unknown_status).is_none());

        let hb = StreamEnvironmentMetricsResponse {
            event: Some(Event::Heartbeat(Box::default())),
            ..Default::default()
        };
        assert_eq!(
            frame(&hb).unwrap(),
            Bytes::from_static(HEARTBEAT_FRAME.as_bytes())
        );
    }
}
