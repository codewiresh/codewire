//! `cw audit ENV` (#6189; SPEC.md "Sandbox audit log"): what happened to a
//! hosted Sandbox and through it. A local VM has no audit log; its refusals
//! are in `cw --local policy log`.

use std::io::IsTerminal as _;

use chrono::{DateTime, Local, TimeDelta, Utc};
use clap::{Args, ValueEnum};
use codewire_proto::codewire::v1::__buffa::oneof::list_audit_events_request::Environment;
use codewire_proto::codewire::v1::{AuditEventKind, ListAuditEventsRequest};

use super::OutputFormat;
use crate::Globals;

mod json;
mod text;

pub(crate) use text::range_words;

/// The range a read shows unless told otherwise.
const DEFAULT_RANGE: TimeDelta = TimeDelta::days(7);
/// How far back the log goes.
const RETENTION: TimeDelta = TimeDelta::days(90);

#[derive(Debug, Args)]
pub(crate) struct AuditArgs {
    #[arg(value_name = "ENV", help = "The cloud Sandbox whose audit log to show")]
    pub(crate) env: String,
    #[arg(
        long = "kind",
        value_enum,
        value_name = "KIND",
        help = "Only these kinds of event; repeat for more"
    )]
    pub(crate) kinds: Vec<KindArg>,
    #[arg(
        long,
        value_name = "WHEN",
        help = "Events since a duration ago, such as 24h or 90d, or a time; 7d by default"
    )]
    pub(crate) since: Option<String>,
    #[arg(
        long,
        value_name = "WHEN",
        help = "Events before a duration ago, or a time"
    )]
    pub(crate) until: Option<String>,
    #[arg(
        long,
        value_name = "N",
        default_value_t = 100,
        help = "At most N events, up to 1000"
    )]
    pub(crate) limit: u32,
    #[arg(
        long,
        value_name = "CURSOR",
        help = "Continue from an answer's next_cursor"
    )]
    pub(crate) cursor: Option<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KindArg {
    Access,
    Lifecycle,
    Policy,
    Refused,
    Credentials,
}

impl KindArg {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Lifecycle => "lifecycle",
            Self::Policy => "policy",
            Self::Refused => "refused",
            Self::Credentials => "credentials",
        }
    }

    fn proto(self) -> AuditEventKind {
        match self {
            Self::Access => AuditEventKind::AUDIT_EVENT_KIND_ACCESS,
            Self::Lifecycle => AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
            Self::Policy => AuditEventKind::AUDIT_EVENT_KIND_POLICY,
            Self::Refused => AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
            Self::Credentials => AuditEventKind::AUDIT_EVENT_KIND_CREDENTIALS,
        }
    }
}

/// A read's range, as `--since` gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Range {
    /// The last so long, up to now.
    Last(TimeDelta),
    Since(DateTime<Utc>),
}

impl Range {
    pub(crate) fn since(self, now: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            Self::Last(duration) => now
                .checked_sub_signed(duration)
                .unwrap_or(DateTime::<Utc>::MIN_UTC),
            Self::Since(time) => time,
        }
    }

    /// Whether a read of this range reaches as far back as the log goes.
    fn reaches_retention(self, now: DateTime<Utc>) -> bool {
        self.since(now) <= now - RETENTION + TimeDelta::minutes(1)
    }
}

/// Whether `value` has the shape of a cloud Sandbox ID, so `cw audit` and
/// `cw --cloud policy log` hand a miss in the live list to orchestration's
/// `AuditService` to resolve a deleted Sandbox under its own authorization.
pub(crate) fn looks_like_deleted_environment_id(value: &str) -> bool {
    let value = value.trim();
    if uuid::Uuid::parse_str(value).is_ok() {
        return true;
    }
    value.strip_prefix("env_").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// The Sandbox's display name for prose and the target to repeat in `cw audit`
/// hints. An empty response name falls back to the caller's argument, and a
/// deleted Sandbox repeats its ID because deleted Sandboxes are read by ID.
pub(crate) fn display_and_command_target(
    answer: &codewire_proto::codewire::v1::ListAuditEventsResponse,
    fallback_env: &str,
    environment_id: &str,
) -> (String, String) {
    let env = answer.environment.as_option();
    let display = env
        .map(|environment| environment.name.trim())
        .filter(|name| !name.is_empty())
        .unwrap_or(fallback_env);
    let display = super::environment::progress::terminal_text(display);
    let command_target = if env.is_some_and(|environment| environment.deleted) {
        let id = env
            .map(|environment| environment.id.trim())
            .filter(|id| !id.is_empty())
            .unwrap_or(environment_id);
        super::environment::progress::terminal_text(id)
    } else {
        display.clone()
    };
    (display, command_target)
}

/// `24h`, `90d`, `30m`, or a time: RFC 3339, or a local `YYYY-MM-DD` or
/// `YYYY-MM-DD HH:MM`.
pub(crate) fn parse_when(value: &str) -> anyhow::Result<Range> {
    let value = value.trim();
    if let Some(unit) = value.chars().last()
        && let Some(amount_str) = value.strip_suffix(unit)
        && let Ok(amount) = amount_str.parse::<i64>()
        && amount > 0
    {
        let duration = match unit {
            'm' => TimeDelta::try_minutes(amount),
            'h' => TimeDelta::try_hours(amount),
            'd' => TimeDelta::try_days(amount),
            _ => None,
        };
        if let Some(duration) = duration
            && Utc::now().checked_sub_signed(duration).is_some()
        {
            return Ok(Range::Last(duration));
        }
    }
    if let Ok(time) = DateTime::parse_from_rfc3339(value) {
        return Ok(Range::Since(time.with_timezone(&Utc)));
    }
    for format in ["%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(value, format)
            && let Some(local) = naive.and_local_timezone(Local).single()
        {
            return Ok(Range::Since(local.with_timezone(&Utc)));
        }
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
        && let Some(local) = date
            .and_hms_opt(0, 0, 0)
            .and_then(|naive| naive.and_local_timezone(Local).single())
    {
        return Ok(Range::Since(local.with_timezone(&Utc)));
    }
    anyhow::bail!("the value {value:?} is not a duration such as 24h or 90d, nor a time")
}

/// The refusal when `cw audit` targets a local VM (SPEC.md "Sandbox audit log").
pub(crate) fn local_vm_audit_refusal(name: &str) -> anyhow::Error {
    let name = super::environment::progress::terminal_text(name);
    crate::error_report::with_next_step(
        anyhow::anyhow!("the environment {name} is a local VM, and local VMs have no audit log"),
        format!("cw --local policy log {name}"),
    )
}

pub(crate) async fn handle(globals: &Globals, args: AuditArgs) -> anyhow::Result<()> {
    if globals.placement == Some(crate::EnvironmentPlacement::Local) {
        return Err(local_vm_audit_refusal(&args.env));
    }
    anyhow::ensure!(
        (1..=1_000).contains(&args.limit),
        "--limit is from 1 to 1000"
    );
    let since = args.since.as_deref().map(parse_when).transpose()?;
    let until = args.until.as_deref().map(parse_when).transpose()?;
    let range = since.unwrap_or(Range::Last(DEFAULT_RANGE));
    let target = super::environment::resolve_unified_environment_target(
        globals,
        globals.placement,
        &args.env,
        "audit",
    )
    .await?;
    let environment_id = match target {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        super::environment::UnifiedEnvironmentTarget::NativeLocal(name) => {
            return Err(local_vm_audit_refusal(&name));
        }
        super::environment::UnifiedEnvironmentTarget::Platform(id) => id,
    };
    let (org_id, _, _) = super::core::resolve_platform_context(globals).await?;
    let client = super::guided_credentials::platform_client(globals)?;
    let now = Utc::now();
    let request = ListAuditEventsRequest {
        org_id: org_id.clone(),
        environment: Some(Environment::EnvironmentId(environment_id.clone())),
        kinds: args.kinds.iter().map(|kind| kind.proto().into()).collect(),
        since: Some(timestamp(range.since(now))).into(),
        until: until.map(|until| timestamp(until.since(now))).into(),
        limit: args.limit,
        cursor: args.cursor.clone().unwrap_or_default(),
        ..Default::default()
    };
    let answer = client.list_audit_events(request).await.map_err(|error| {
        read_error(
            error,
            &what_was_read(&args.env, "events", &range),
            "events",
            &format!("cw audit {} --since 7d", args.env),
        )
    })?;
    if matches!(args.output, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&json::answer(&answer))?);
        return Ok(());
    }
    let (name, command_target) = display_and_command_target(&answer, &args.env, &environment_id);
    let lines: Vec<codewire_audit_text::Line> = answer
        .events
        .iter()
        .map(codewire_audit_text::render)
        .collect();
    let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
    let style = caps.stdout_style();
    if lines.is_empty() {
        println!("{}", text::nothing(&name, &args.kinds, &range));
        let step = if !args.kinds.is_empty() {
            Some(format!("cw audit {command_target}"))
        } else if !range.reaches_retention(now) {
            Some(format!("cw audit {command_target} --since 90d"))
        } else {
            None
        };
        if let Some(step) = step {
            println!("\n{} {step}", style.status(crate::output::Status::Next));
        }
        return Ok(());
    }
    let printed: Vec<text::Printed<'_>> = answer
        .events
        .iter()
        .zip(&lines)
        .map(|(event, line)| text::Printed {
            first: event
                .first
                .as_option()
                .and_then(|first| DateTime::from_timestamp(first.seconds, 0))
                .unwrap_or(now)
                .with_timezone(&Local),
            line,
        })
        .collect();
    let columns = if std::io::stdout().is_terminal() {
        usize::from(caps.columns)
    } else {
        usize::MAX
    };
    print!(
        "{}",
        text::events(&printed, Local::now().date_naive(), columns, style)
    );
    println!("\n{}", text::showing(&args.kinds, &range));
    if !answer.next_cursor.is_empty() {
        println!(
            "Older events in this range: `cw audit {command_target} --cursor {}`.",
            answer.next_cursor
        );
    } else if !range.reaches_retention(now)
        && older_exist(
            &client,
            &org_id,
            &environment_id,
            &args.kinds,
            range.since(now),
        )
        .await
    {
        println!("`cw audit {command_target} --since 90d` shows older events.");
    }
    let selected = answer
        .policy
        .as_option()
        .map(|policy| (policy.name.as_str(), policy.revision));
    if let Some(step) = codewire_audit_text::next_step(&lines, selected) {
        let step = match step {
            codewire_audit_text::Step::Allow { policy, target } => {
                format!("cw --cloud policy allow {policy} {target}")
            }
            codewire_audit_text::Step::CreateFromLocked { target } => {
                format!("cw --cloud policy create NAME --from locked --allow {target}")
            }
        };
        println!("\n{} {step}", style.status(crate::output::Status::Next));
    }
    Ok(())
}

/// Whether any event of these kinds began before `before`, within the log's
/// 90 days. A failed read claims nothing.
async fn older_exist(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
    kinds: &[KindArg],
    before: DateTime<Utc>,
) -> bool {
    client
        .list_audit_events(ListAuditEventsRequest {
            org_id: org_id.to_owned(),
            environment: Some(Environment::EnvironmentId(environment_id.to_owned())),
            kinds: kinds.iter().map(|kind| kind.proto().into()).collect(),
            since: Some(timestamp(Utc::now() - RETENTION)).into(),
            until: Some(timestamp(before)).into(),
            limit: 1,
            ..Default::default()
        })
        .await
        .is_ok_and(|answer| !answer.events.is_empty())
}

fn timestamp(time: DateTime<Utc>) -> buffa_types::Timestamp {
    buffa_types::Timestamp::from_unix(
        time.timestamp(),
        i32::try_from(time.timestamp_subsec_nanos()).unwrap_or(0),
    )
}

/// The read's refusals in words: a platform without the read, its time
/// bound with a shorter range to read instead, and its rate limit. `what` is
/// what was read, such as `90 days of walk-docs's events`; `shorter` the
/// command that reads less.
pub(crate) fn read_error(
    error: codewire_client::ClientError,
    what: &str,
    noun: &str,
    shorter: &str,
) -> anyhow::Error {
    use connectrpc::ErrorCode;
    match error.code() {
        ErrorCode::Unimplemented => anyhow::anyhow!("this Codewire server has no audit log yet"),
        ErrorCode::DeadlineExceeded => crate::error_report::with_next_step(
            anyhow::anyhow!("reading {what} took too long"),
            shorter,
        ),
        ErrorCode::ResourceExhausted if error.reason() == Some("rate_limited") => {
            anyhow::anyhow!("you've read {noun} 30 times in the last minute; try again in a minute")
        }
        _ => crate::environment_client::display_client_error(error),
    }
}

/// `90 days of walk-docs's events`, or `walk-docs's events since …`.
pub(crate) fn what_was_read(name: &str, noun: &str, range: &Range) -> String {
    match range {
        Range::Last(_) => format!(
            "{} of {name}'s {noun}",
            text::range_words(range).trim_start_matches("the last ")
        ),
        Range::Since(_) => format!("{name}'s {noun} {}", text::range_words(range)),
    }
}

#[cfg(test)]
mod tests;
