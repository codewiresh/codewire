//! The Audit log page's view: the read's events in `cw audit`'s words
//! (codewire-audit-text), grouped by day, with the filters that chose them.
//! Times are UTC here; the page's script shows them in the viewer's zone.

use codewire_audit_text::{Line, Piece, Step};
use codewire_proto::codewire::v1::{AuditEventKind, ListAuditEventsResponse};

/// The five kinds, as the chips name them and the query spells them.
pub(crate) const KINDS: [(AuditEventKind, &str, &str); 5] = [
    (AuditEventKind::AUDIT_EVENT_KIND_ACCESS, "access", "Access"),
    (
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        "lifecycle",
        "Lifecycle",
    ),
    (AuditEventKind::AUDIT_EVENT_KIND_POLICY, "policy", "Policy"),
    (
        AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
        "refused",
        "Refused",
    ),
    (
        AuditEventKind::AUDIT_EVENT_KIND_CREDENTIALS,
        "credentials",
        "Credentials",
    ),
];

/// The time choices: query value, label, the range in words, its length.
pub(crate) const RANGES: [(&str, &str, &str, i64); 4] = [
    ("1h", "Last hour", "the last hour", 3_600),
    ("24h", "Last 24 hours", "the last 24 hours", 86_400),
    ("7d", "Last 7 days", "the last 7 days", 7 * 86_400),
    ("90d", "Last 90 days", "the last 90 days", 90 * 86_400),
];

pub(crate) const DEFAULT_RANGE: &str = "7d";

/// What the page was asked to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Filters {
    /// Query names of the chosen kinds; empty is every kind.
    pub(crate) kinds: Vec<&'static str>,
    pub(crate) range: &'static str,
    pub(crate) cursor: String,
}

impl Filters {
    /// From the page's query string: repeated `kind`, `range`, `cursor`.
    /// Anything unknown is ignored.
    pub(crate) fn parse(query: &str) -> Self {
        let mut filters = Self {
            range: DEFAULT_RANGE,
            ..Self::default()
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "kind" => {
                    if let Some((_, name, _)) = KINDS.iter().find(|(_, name, _)| *name == value)
                        && !filters.kinds.contains(name)
                    {
                        filters.kinds.push(name);
                    }
                }
                "range" => {
                    if let Some((name, ..)) = RANGES.iter().find(|(name, ..)| *name == value) {
                        filters.range = name;
                    }
                }
                "cursor" if value.len() <= 512 => filters.cursor = value.into_owned(),
                _ => {}
            }
        }
        filters
    }

    pub(crate) fn proto_kinds(&self) -> Vec<AuditEventKind> {
        KINDS
            .iter()
            .filter(|(_, name, _)| self.kinds.contains(name))
            .map(|(kind, ..)| *kind)
            .collect()
    }

    pub(crate) fn range_seconds(&self) -> i64 {
        RANGES
            .iter()
            .find(|(name, ..)| *name == self.range)
            .map_or(7 * 86_400, |range| range.3)
    }

    fn range_words(&self) -> &'static str {
        RANGES
            .iter()
            .find(|(name, ..)| *name == self.range)
            .map_or("the last 7 days", |range| range.2)
    }

    /// `access`, `access or policy`: the kinds as a phrase.
    fn kinds_words(&self, joiner: &str) -> String {
        let names: Vec<&str> = self
            .kinds
            .iter()
            .map(|kind| {
                if *kind == "credentials" {
                    "credential"
                } else {
                    kind
                }
            })
            .collect();
        match names.as_slice() {
            [] => String::new(),
            [one] => (*one).to_owned(),
            [head @ .., last] => format!("{} {joiner} {last}", head.join(", ")),
        }
    }

    /// The page's own query for these filters, with another range or cursor.
    pub(crate) fn query(&self, range: &str, cursor: &str) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for kind in &self.kinds {
            query.append_pair("kind", kind);
        }
        if range != DEFAULT_RANGE {
            query.append_pair("range", range);
        }
        if !cursor.is_empty() {
            query.append_pair("cursor", cursor);
        }
        query.finish()
    }
}

/// One run of an event's words, as the template draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fragment {
    Text(String),
    Code(String),
    /// A time: RFC 3339 for the browser, and its UTC `HH:MM`.
    Time {
        iso: String,
        text: String,
    },
}

/// Splits `pypi.org:443`, `[2001:db8::1]:8443`, or `203.0.113.9` into
/// `(host, port)`, defaulting to port 443 when no port is present.
pub(crate) fn split_target(target: &str) -> Option<(String, u32)> {
    // An IPv6 address with a port is bracketed; a bare one has no port.
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.starts_with('[') => {
            (host, port.parse::<u32>().ok()?)
        }
        _ => (target, 443),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty() && (1..=65_535).contains(&port)).then(|| (host.to_owned(), port))
}

/// What a refused event offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    None,
    /// A one-step Allow into the selected policy.
    Allow {
        policy: String,
        revision: u32,
        target: String,
        host: String,
        port: String,
    },
    /// The Sandbox selects `locked` (a built-in that cannot be edited): offer
    /// creating a new policy from `locked` with this destination.
    CreateFromLocked {
        target: String,
        host: String,
        port: String,
    },
    /// A member can't edit the policy.
    Ask {
        target: String,
    },
    AllowedSince(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) id: String,
    pub(crate) kind: &'static str,
    pub(crate) label: &'static str,
    /// `info`, `warning`, `danger` or empty.
    pub(crate) tone: &'static str,
    pub(crate) time: Fragment,
    pub(crate) sentence: Vec<Fragment>,
    pub(crate) details: Vec<Vec<Fragment>>,
    pub(crate) offer: Offer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Day {
    /// `2026-11-23`, which the page's script regroups by.
    pub(crate) date: String,
    pub(crate) heading: String,
    pub(crate) rows: Vec<Row>,
}

/// The page's chips and choices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chip {
    pub(crate) name: &'static str,
    pub(crate) label: &'static str,
    pub(crate) checked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RangeChoice {
    pub(crate) value: &'static str,
    pub(crate) label: &'static str,
    pub(crate) selected: bool,
}

/// The page, ready to draw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuditPage {
    pub(crate) environment_id: String,
    pub(crate) environment: String,
    /// This server has no audit log.
    pub(crate) unavailable: bool,
    pub(crate) error: String,
    pub(crate) message: String,
    pub(crate) days: Vec<Day>,
    /// The empty state's title and its one link, when there is nothing.
    pub(crate) empty: String,
    pub(crate) empty_link: Option<(&'static str, String)>,
    pub(crate) showing: String,
    pub(crate) older: Option<String>,
}

fn utc_time(seconds: i64) -> Fragment {
    let day = seconds.rem_euclid(86_400);
    Fragment::Time {
        iso: crate::time_display::format_rfc3339_secs_from_unix(seconds),
        text: format!("{:02}:{:02}", day / 3_600, day % 3_600 / 60),
    }
}

fn fragments(pieces: &[Piece]) -> Vec<Fragment> {
    pieces
        .iter()
        .map(|piece| match piece {
            Piece::Text(text) => Fragment::Text(text.clone()),
            Piece::Code(text) => Fragment::Code(text.clone()),
            Piece::Time(seconds) => utc_time(*seconds),
        })
        .collect()
}

/// Today, Yesterday, then `Saturday 21 November`, by UTC day.
fn day_heading(day: i64, today: i64) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[weekday] [day padding:none] [month repr:long]");
    match today - day {
        0 => "Today".to_owned(),
        1 => "Yesterday".to_owned(),
        _ => time::OffsetDateTime::from_unix_timestamp(day * 86_400)
            .ok()
            .and_then(|time| time.format(FMT).ok())
            .unwrap_or_default(),
    }
}

fn offer(line: &Line, selected: Option<(&str, u32)>, can_edit: bool) -> Offer {
    if let Some(revision) = line.allowed_since {
        return Offer::AllowedSince(revision);
    }
    match line.step(selected) {
        Some(Step::Allow { policy, target }) if can_edit => {
            let (host, port) = split_target(&target)
                .map(|(h, p)| (h, p.to_string()))
                .unwrap_or_else(|| (target.clone(), String::new()));
            Offer::Allow {
                revision: selected.map_or(0, |(_, revision)| revision),
                policy,
                target,
                host,
                port,
            }
        }
        Some(Step::Allow { target, .. }) => Offer::Ask { target },
        Some(Step::CreateFromLocked { target }) if can_edit => {
            let (host, port) = split_target(&target)
                .map(|(h, p)| (h, p.to_string()))
                .unwrap_or_else(|| (target.clone(), String::new()));
            Offer::CreateFromLocked { target, host, port }
        }
        Some(Step::CreateFromLocked { target }) => Offer::Ask { target },
        None => Offer::None,
    }
}

/// Recent refusal rows for a Sandbox (Network access dialog), newest first.
pub(crate) fn refusal_rows(
    response: &ListAuditEventsResponse,
    can_edit: bool,
    limit: usize,
) -> Vec<Row> {
    let policy = response.policy.as_option();
    let selected = policy.map(|policy| (policy.name.as_str(), policy.revision));
    response
        .events
        .iter()
        .filter(|event| event.kind.as_known() == Some(AuditEventKind::AUDIT_EVENT_KIND_REFUSED))
        .take(limit)
        .map(|event| {
            let first = event.first.as_option().map_or(0, |time| time.seconds);
            row(
                &event.id,
                codewire_audit_text::render(event),
                first,
                selected,
                can_edit,
                false,
            )
        })
        .collect()
}

/// One refusal row attributed to a Sandbox on a policy's detail page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PolicyRefusalRow {
    pub(crate) environment_id: String,
    pub(crate) environment_name: String,
    pub(crate) sort_seconds: i64,
    pub(crate) row: Row,
}

/// Recent refusal rows for one Sandbox that were refused under `policy_name`.
pub(crate) fn policy_refusal_rows(
    response: &ListAuditEventsResponse,
    policy_name: &str,
    policy_revision: u32,
    can_edit: bool,
) -> Vec<PolicyRefusalRow> {
    let environment = response.environment.as_option();
    let environment_id = environment.map(|env| env.id.clone()).unwrap_or_default();
    let environment_name = environment
        .map(|env| {
            if env.name.is_empty() {
                env.id.clone()
            } else {
                env.name.clone()
            }
        })
        .unwrap_or_default();
    let selected = Some((policy_name, policy_revision));
    response
        .events
        .iter()
        .filter(|event| event.kind.as_known() == Some(AuditEventKind::AUDIT_EVENT_KIND_REFUSED))
        .filter_map(|event| {
            let line = codewire_audit_text::render(event);
            let refusal = line.refusal.as_ref()?;
            if refusal.policy != policy_name {
                return None;
            }
            let first = event.first.as_option().map_or(0, |time| time.seconds);
            let last = event.last.as_option().map_or(first, |time| time.seconds);
            Some(PolicyRefusalRow {
                environment_id: environment_id.clone(),
                environment_name: environment_name.clone(),
                sort_seconds: last.max(first),
                row: row(&event.id, line, first, selected, can_edit, false),
            })
        })
        .collect()
}

fn row(
    id: &str,
    line: Line,
    first: i64,
    selected: Option<(&str, u32)>,
    can_edit: bool,
    danger: bool,
) -> Row {
    let (label, tone) = match line.kind {
        "access" => ("Access", ""),
        "lifecycle" => ("Lifecycle", ""),
        "policy" => ("Policy", "info"),
        "refused" => ("Refused", "warning"),
        "credentials" => ("Credentials", ""),
        _ => ("Other", ""),
    };
    Row {
        id: id.to_owned(),
        kind: line.kind,
        label,
        tone: if danger { "danger" } else { tone },
        time: utc_time(first),
        offer: offer(&line, selected, can_edit),
        sentence: fragments(&line.sentence),
        details: line
            .details
            .iter()
            .map(|detail| fragments(detail))
            .collect(),
    }
}

/// The page for one read's answer.
pub(crate) fn page(
    response: &ListAuditEventsResponse,
    filters: &Filters,
    now: i64,
    can_edit: bool,
) -> AuditPage {
    use codewire_proto::codewire::v1::__buffa::oneof::audit_event;
    use codewire_proto::codewire::v1::audit_policy_change::Action;
    let environment = response.environment.as_option();
    let name = environment
        .map(|environment| environment.name.clone())
        .unwrap_or_default();
    let policy = response.policy.as_option();
    let selected = policy.map(|policy| (policy.name.as_str(), policy.revision));
    let today = now.div_euclid(86_400);
    let mut days: Vec<Day> = Vec::new();
    for event in &response.events {
        let first = event.first.as_option().map_or(0, |time| time.seconds);
        let failed_closed = matches!(
            &event.detail,
            Some(audit_event::Detail::Policy(change))
                if change.action.as_known() == Some(Action::ACTION_FAILED_CLOSED)
        );
        let row = row(
            &event.id,
            codewire_audit_text::render(event),
            first,
            selected,
            can_edit,
            failed_closed,
        );
        const DATE_FMT: &[time::format_description::FormatItem<'_>] =
            time::macros::format_description!("[year]-[month]-[day]");
        let day = first.div_euclid(86_400);
        let date = time::OffsetDateTime::from_unix_timestamp(day * 86_400)
            .ok()
            .and_then(|time| time.format(DATE_FMT).ok())
            .unwrap_or_default();
        match days.last_mut() {
            Some(last) if last.date == date => last.rows.push(row),
            _ => days.push(Day {
                heading: day_heading(day, today),
                date,
                rows: vec![row],
            }),
        }
    }
    let words = filters.range_words();
    let (empty, empty_link) = match (days.is_empty(), filters.kinds.is_empty()) {
        (false, _) => (String::new(), None),
        (true, true) => (
            format!("Nothing recorded for {name} in {words}"),
            (filters.range != "90d").then(|| {
                (
                    "Show older events",
                    format!("?{}", filters.query("90d", "")),
                )
            }),
        ),
        (true, false) => (
            format!(
                "No {} events for {name} in {words}",
                filters.kinds_words("or")
            ),
            Some(("Show everything", "?".to_owned())),
        ),
    };
    let showing = if filters.kinds.is_empty() {
        format!("Showing {words}.")
    } else {
        format!(
            "Showing {} events from {words}.",
            filters.kinds_words("and")
        )
    };
    // The cursor goes further back within the range; past it, the 90 days.
    let older = if !response.next_cursor.is_empty() {
        Some(format!(
            "?{}",
            filters.query(filters.range, &response.next_cursor)
        ))
    } else if !days.is_empty() && filters.range != "90d" {
        Some(format!("?{}", filters.query("90d", "")))
    } else {
        None
    };
    AuditPage {
        environment_id: environment
            .map(|environment| environment.id.clone())
            .unwrap_or_default(),
        environment: name,
        days,
        empty,
        empty_link,
        showing: if response.events.is_empty() {
            String::new()
        } else {
            showing
        },
        older,
        ..AuditPage::default()
    }
}

pub(crate) fn chips(filters: &Filters) -> Vec<Chip> {
    KINDS
        .iter()
        .map(|(_, name, label)| Chip {
            name,
            label,
            checked: filters.kinds.contains(name),
        })
        .collect()
}

pub(crate) fn ranges(filters: &Filters) -> Vec<RangeChoice> {
    RANGES
        .iter()
        .map(|(value, label, ..)| RangeChoice {
            value,
            label,
            selected: *value == filters.range,
        })
        .collect()
}
