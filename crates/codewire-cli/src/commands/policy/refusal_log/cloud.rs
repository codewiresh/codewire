//! `cw --cloud policy log ENV` (#6189; SPEC.md "Sandbox audit log"): a hosted
//! Sandbox's refusals as `cw --local policy log` shows a local VM's (#4717),
//! from the audit log's `refused` events of the range, one row per
//! destination, protocol, port, reason, policy and revision.

use std::collections::HashMap;
use std::io::IsTerminal as _;

use codewire_egress_policy::lease::RefusalReason;
use codewire_proto::codewire::v1::__buffa::oneof::{
    audit_event::Detail, list_audit_events_request::Environment,
};
use codewire_proto::codewire::v1::{
    AuditEvent, AuditEventKind, AuditProtocol, ListAuditEventsRequest,
};
use time::{Duration, OffsetDateTime};

use super::{LogCounts, PolicyLogArgs, Protocol, Reason, Row, json, next_step_for, table};
use crate::Globals;
use crate::commands::OutputFormat;
use crate::commands::audit::{Range, parse_when, read_error, what_was_read};
use crate::output::{Capabilities, OutputMode, Status};

const DEFAULT_RANGE: Duration = Duration::days(7);

impl Row {
    /// A `refused` event as a row, or `None` for any other event or one this
    /// build can't read, which is left out.
    fn from_audit(event: &AuditEvent) -> Option<Self> {
        let Some(Detail::Refused(refusal)) = &event.detail else {
            return None;
        };
        let destination = (!refusal.withheld && !refusal.destination.is_empty())
            .then(|| refusal.destination.clone());
        let named = destination
            .as_deref()
            .is_none_or(|destination| destination.parse::<std::net::IpAddr>().is_err());
        let (protocol, port) = match refusal.protocol.as_known()? {
            AuditProtocol::AUDIT_PROTOCOL_DNS => (Protocol::Dns, None),
            AuditProtocol::AUDIT_PROTOCOL_TCP => {
                (Protocol::Tcp, Some(u16::try_from(refusal.port?).ok()?))
            }
            AuditProtocol::AUDIT_PROTOCOL_UDP => {
                (Protocol::Udp, Some(u16::try_from(refusal.port?).ok()?))
            }
            AuditProtocol::AUDIT_PROTOCOL_UNSPECIFIED => return None,
        };
        let reason = match refusal.source.as_str() {
            "credentials" => {
                codewire_access::RefusalCode::from_code(&refusal.reason).map(Reason::Credentials)?
            }
            "" | "network" => RefusalReason::ALL
                .into_iter()
                .find(|reason| reason.code() == refusal.reason)
                .map(Reason::Network)?,
            _ => return None,
        };
        let millis = |timestamp: Option<&buffa_types::Timestamp>| {
            timestamp.map_or(0, |timestamp| timestamp.seconds.saturating_mul(1_000))
        };
        Some(Self {
            destination,
            named,
            address: (!refusal.address.is_empty()).then(|| refusal.address.clone()),
            protocol,
            port,
            reason,
            policy: (!refusal.policy.is_empty())
                .then(|| (refusal.policy.clone(), refusal.revision)),
            first_unix_ms: millis(event.first.as_option()),
            last_unix_ms: millis(event.last.as_option().or(event.first.as_option())),
            count: event.count,
        })
    }
}

/// What one read found: its rows, the destinations it left out, its range,
/// and the Sandbox's selected policy and revision.
struct Found<'a> {
    environment: &'a str,
    audit_target: &'a str,
    rows: &'a [Row],
    left_out: u64,
    range: &'a Range,
    selected: &'a HashMap<String, u32>,
}

/// The table, the destinations it didn't list, the range, and the step.
fn text(
    found: &Found<'_>,
    now_unix_ms: i64,
    columns: usize,
    style: crate::output::Style,
) -> String {
    let Found {
        environment,
        audit_target,
        rows,
        left_out,
        range,
        selected,
    } = *found;
    let words = crate::commands::audit::range_words(range);
    if rows.is_empty() && left_out == 0 {
        return format!(
            "Nothing refused by {environment} in {words}.\n\n{} cw audit {audit_target}\n",
            style.status(Status::Next)
        );
    }
    let mut output = table(rows, now_unix_ms, columns);
    if left_out > 0 {
        output.push_str(&format!(
            "\n{left_out} more refused {} not listed.\n",
            if left_out == 1 {
                "destination is"
            } else {
                "destinations are"
            }
        ));
    }
    output.push_str(&format!("\nShowing {words}.\n"));
    if let Some(step) = next_step_for(rows, selected, "--cloud") {
        output.push_str(&format!("\n{} {step}\n", style.status(Status::Next)));
    }
    output
}

pub(in crate::commands::policy) async fn handle(
    globals: &Globals,
    args: PolicyLogArgs,
) -> anyhow::Result<()> {
    let range = args
        .since
        .as_deref()
        .map(parse_when)
        .transpose()?
        .unwrap_or(Range::Last(DEFAULT_RANGE));
    let target = crate::commands::environment::resolve_unified_environment_target(
        globals,
        Some(crate::commands::EnvironmentPlacement::Platform),
        &args.env,
        "policy log",
    )
    .await?;
    let environment_id = match target {
        crate::commands::environment::UnifiedEnvironmentTarget::Platform(id) => id,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        crate::commands::environment::UnifiedEnvironmentTarget::NativeLocal(name) => {
            return Err(crate::error_report::with_next_step(
                anyhow::anyhow!("the environment {name} is a local VM"),
                format!("cw --local policy log {name}"),
            ));
        }
    };
    let (org_id, _, _) = crate::commands::core::resolve_platform_context(globals).await?;
    let client = crate::commands::guided_credentials::platform_client(globals)?;
    let now = OffsetDateTime::now_utc();
    let since = range.since(now);
    let requested = crate::commands::environment::progress::terminal_text(&args.env);
    let answer = client
        .list_audit_events(ListAuditEventsRequest {
            org_id,
            environment: Some(Environment::EnvironmentId(environment_id.clone())),
            kinds: vec![AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into()],
            since: Some(buffa_types::Timestamp::from_unix(since.unix_timestamp(), 0)).into(),
            group_by_subject: true,
            ..Default::default()
        })
        .await
        .map_err(|error| {
            read_error(
                error,
                &what_was_read(&requested, "refusals", &range),
                "refusals",
                &format!("cw --cloud policy log {requested} --since 7d"),
            )
        })?;
    let rows: Vec<Row> = answer.events.iter().filter_map(Row::from_audit).collect();
    if matches!(args.output, OutputFormat::Json) {
        let counts = LogCounts {
            dropped: answer.left_out,
            rejected: 0,
        };
        println!("{}", json(&rows, counts)?);
        return Ok(());
    }
    let caps = Capabilities::from_process(OutputMode::Text);
    let columns = if std::io::stdout().is_terminal() {
        usize::from(caps.columns)
    } else {
        usize::MAX
    };
    let selected: HashMap<String, u32> = answer
        .policy
        .as_option()
        .map(|policy| (policy.name.clone(), policy.revision))
        .into_iter()
        .collect();
    let (display_name, audit_target) =
        crate::commands::audit::display_and_command_target(&answer, &args.env, &environment_id);
    let found = Found {
        environment: &display_name,
        audit_target: &audit_target,
        rows: &rows,
        left_out: answer.left_out,
        range: &range,
        selected: &selected,
    };
    print!(
        "{}",
        text(
            &found,
            (now.unix_timestamp_nanos() / 1_000_000) as i64,
            columns,
            caps.stdout_style(),
        )
    );
    Ok(())
}

#[cfg(test)]
mod tests;

/// `cw info`'s line for a hosted Sandbox, as a local VM's says it: how many
/// requests were refused in the last 7 days and when the last was, naming
/// `cw --cloud policy log`. `None` when nothing was refused, or the read
/// failed or isn't there: `cw info` still answers.
pub(crate) async fn info_line(
    globals: &Globals,
    org_id: &str,
    environment_id: &str,
    name: &str,
) -> Option<String> {
    let client = crate::commands::guided_credentials::platform_client(globals).ok()?;
    let now = OffsetDateTime::now_utc();
    let answer = client
        .list_audit_events(ListAuditEventsRequest {
            org_id: org_id.to_owned(),
            environment: Some(Environment::EnvironmentId(environment_id.to_owned())),
            kinds: vec![AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into()],
            since: Some(buffa_types::Timestamp::from_unix(
                (now - DEFAULT_RANGE).unix_timestamp(),
                0,
            ))
            .into(),
            group_by_subject: true,
            ..Default::default()
        })
        .await
        .ok()?;
    let rows: Vec<Row> = answer.events.iter().filter_map(Row::from_audit).collect();
    let refused: u64 = rows.iter().map(|row| row.count).sum();
    let last = rows.iter().map(|row| row.last_unix_ms).max()?;
    (refused > 0).then(|| {
        info_text(
            refused,
            last,
            (now.unix_timestamp_nanos() / 1_000_000) as i64,
            name,
        )
    })
}

fn info_text(refused: u64, last_unix_ms: i64, now_unix_ms: i64, name: &str) -> String {
    format!(
        "{:<14} {refused} {} in the last 7 days, the last {}; `cw --cloud policy log {name}` lists them\n",
        "Refused:",
        if refused == 1 { "request" } else { "requests" },
        super::ago(last_unix_ms, now_unix_ms),
    )
}
