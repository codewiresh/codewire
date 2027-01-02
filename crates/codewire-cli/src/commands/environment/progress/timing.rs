//! Honest create-phase timing parsers and inline renderer for `cw create`.
//!
//! Separates control-plane/scheduling wait from host VM creation (`POST /v1/vms`)
//! and guest connection/readiness so orchestration overhead is never mislabeled
//! as `Creating VM`.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{ACCESS_READY_LABEL, CREATE_CLAIM_LABEL, SCHEDULING_LABEL, format_duration};
use crate::output::{Capabilities, Status, StatusLine};

/// Server-reported phase timings parsed from the W3C `Server-Timing` header on
/// `CreateEnvironment` responses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CreateServerTiming {
    pub(crate) control_plane_ms: Option<u64>,
    pub(crate) vm_create_ms: Option<u64>,
    pub(crate) connect_ms: Option<u64>,
    pub(crate) total_ms: Option<u64>,
}

/// Optional structured timing fields carried on a `create_claim`
/// `environment_logs` row's metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CreateClaimMetadataTiming {
    pub(super) control_plane_ms: Option<u64>,
    pub(super) scheduling_ms: Option<u64>,
    pub(super) vm_create_ms: Option<u64>,
}

/// Parses a W3C `Server-Timing` header value such as
/// `control-plane;dur=85, vm-create;dur=387, connect;dur=12, total;dur=484`.
/// Returns `None` when no recognized create-phase metric is present.
pub(crate) fn parse_server_timing_header(raw: &str) -> Option<CreateServerTiming> {
    let mut timing = CreateServerTiming::default();
    let mut any = false;
    for entry in raw.split(',') {
        let mut parts = entry.split(';').map(str::trim);
        let Some(name) = parts.next().filter(|name| !name.is_empty()) else {
            continue;
        };
        let dur_ms = parts.find_map(|param| {
            let (key, value) = param.split_once('=')?;
            if !key.trim().eq_ignore_ascii_case("dur") {
                return None;
            }
            parse_ms_token(value.trim())
        });
        let Some(ms) = dur_ms else {
            continue;
        };
        if name.eq_ignore_ascii_case("control-plane") {
            timing.control_plane_ms = Some(ms);
            any = true;
        } else if name.eq_ignore_ascii_case("vm-create") {
            timing.vm_create_ms = Some(ms);
            any = true;
        } else if name.eq_ignore_ascii_case("connect") {
            timing.connect_ms = Some(ms);
            any = true;
        } else if name.eq_ignore_ascii_case("total") {
            timing.total_ms = Some(ms);
            any = true;
        }
    }
    any.then_some(timing)
}

fn parse_ms_token(raw: &str) -> Option<u64> {
    let cleaned = raw.trim_matches('"');
    if let Ok(int) = cleaned.parse::<u64>() {
        return Some(int);
    }
    let (whole, frac) = cleaned.split_once('.')?;
    if whole.is_empty() || frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = whole.parse::<u64>().ok()?;
    let round_up = frac.as_bytes().first().is_some_and(|&b| b >= b'5');
    Some(base.saturating_add(u64::from(round_up)))
}

/// Splits a completed `create_claim` event + optional client RPC wait into
/// honest `(scheduling_duration, vm_create_duration)` so control-plane overhead
/// is never merged into `Creating VM`.
pub(super) fn split_create_claim_durations(
    metadata: Option<&Value>,
    measured: Option<(Duration, bool)>,
    request_elapsed: Option<Duration>,
) -> (Option<Duration>, Option<(Duration, bool)>) {
    let meta = parse_create_claim_metadata(metadata);
    let scheduling = match request_elapsed {
        Some(rpc_d) => {
            let server_sched_ms = meta.control_plane_ms.or(meta.scheduling_ms).unwrap_or(0);
            Some(rpc_d.saturating_add(Duration::from_millis(server_sched_ms)))
        }
        None => meta
            .control_plane_ms
            .or(meta.scheduling_ms)
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis),
    };
    let vm_create = meta
        .vm_create_ms
        .map(|ms| (Duration::from_millis(ms), true))
        .or(measured);
    (scheduling, vm_create)
}

/// Extracts optional structured phase timing fields from a `create_claim`
/// log row's JSON metadata.
pub(super) fn parse_create_claim_metadata(metadata: Option<&Value>) -> CreateClaimMetadataTiming {
    let Some(metadata) = metadata else {
        return CreateClaimMetadataTiming::default();
    };
    CreateClaimMetadataTiming {
        control_plane_ms: metadata_u64(metadata, "control_plane_ms"),
        scheduling_ms: metadata_u64(metadata, "scheduling_ms"),
        vm_create_ms: metadata_u64(metadata, "vm_create_ms"),
    }
}

fn metadata_u64(metadata: &Value, key: &str) -> Option<u64> {
    let value = metadata.get(key)?;
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|v| u64::try_from(v).ok()))
}

/// Renders honest phase breakdown lines for an inline-settled `cw create`
/// (`create_already_ready == true`) when the server supplied `Server-Timing`.
///
/// Client network/serialization overhead outside `server_total` is folded into
/// `Scheduling VM` so the sum of displayed stages matches the client's
/// observed wall-clock duration and `Creating VM` reflects only host VM boot /
/// claim work.
pub(crate) fn render_inline_create_timing<W: Write>(
    out: W,
    caps: &Capabilities,
    timing: CreateServerTiming,
    rpc_elapsed: Duration,
) -> std::io::Result<()> {
    if caps.is_machine() {
        return Ok(());
    }
    let Some(vm_create_ms) = timing.vm_create_ms else {
        return Ok(());
    };
    let control_plane_ms = timing.control_plane_ms.unwrap_or(0);
    let connect_ms = timing.connect_ms.unwrap_or(0);
    let server_total_ms = timing.total_ms.unwrap_or_else(|| {
        control_plane_ms
            .saturating_add(vm_create_ms)
            .saturating_add(connect_ms)
    });
    let client_network = rpc_elapsed.saturating_sub(Duration::from_millis(server_total_ms));
    let scheduling = Duration::from_millis(control_plane_ms).saturating_add(client_network);
    let vm_create = Duration::from_millis(vm_create_ms);

    let now = Instant::now();
    let mut status = StatusLine::with_clock(out, caps, move || now);
    if !scheduling.is_zero() || timing.control_plane_ms.is_some() {
        let text = format_duration(scheduling, true);
        status.record(0, Some(Status::Done), SCHEDULING_LABEL, Some(&text))?;
    }
    let vm_text = format_duration(vm_create, true);
    status.record(0, Some(Status::Done), CREATE_CLAIM_LABEL, Some(&vm_text))?;
    if connect_ms > 0 {
        let connect_text = format_duration(Duration::from_millis(connect_ms), true);
        status.record(
            0,
            Some(Status::Done),
            ACCESS_READY_LABEL,
            Some(&connect_text),
        )?;
    }
    Ok(())
}
