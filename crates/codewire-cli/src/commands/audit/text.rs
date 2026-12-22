//! `cw audit`'s text (SPEC.md "Sandbox audit log", `cw audit ENV`; the exact
//! text is `docs/design/previews/cw-audit.txt`): events grouped by local
//! day, each line its local time, its kind and its words, wrapped under the
//! words after a `·` where it can, else at a word.

use codewire_audit_text::Line;
use time::{Date, OffsetDateTime};

use crate::output::{Role, Style};

/// The kind column fits the longest kind, `credentials`.
const KIND_WIDTH: usize = 11;
/// Two spaces, `HH:MM`, two spaces, the kind column, two spaces.
const WORDS_COLUMN: usize = 2 + 5 + 2 + KIND_WIDTH + 2;
/// The narrowest the words get, so a very narrow terminal still wraps.
const MIN_WORDS: usize = 24;

/// One event to print: when it began, and its words.
pub(super) struct Printed<'a> {
    pub(super) first: OffsetDateTime,
    pub(super) line: &'a Line,
}

/// `Today`, `Yesterday`, or the weekday and date.
fn day_heading(day: Date, today: Date) -> String {
    const HEADING_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[weekday] [day padding:none] [month repr:long]");
    if day == today {
        "Today".to_owned()
    } else if today.previous_day() == Some(day) {
        "Yesterday".to_owned()
    } else {
        day.format(HEADING_FMT).unwrap_or_default()
    }
}

/// The events, newest first, under their day headings, for a terminal
/// `columns` wide.
pub(super) fn events(printed: &[Printed<'_>], today: Date, columns: usize, style: Style) -> String {
    const TIME_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[hour]:[minute]");
    let local_time = |seconds: i64| {
        OffsetDateTime::from_unix_timestamp(seconds)
            .ok()
            .map(crate::time_util::to_local)
            .and_then(|time| time.format(TIME_FMT).ok())
            .unwrap_or_default()
    };
    let width = columns.saturating_sub(WORDS_COLUMN).max(MIN_WORDS);
    let mut output = String::new();
    let mut day = None;
    for event in printed {
        let this_day = event.first.date();
        if day != Some(this_day) {
            if day.is_some() {
                output.push('\n');
            }
            output.push_str(&style.paint(Role::Strong, &day_heading(this_day, today)));
            output.push('\n');
            day = Some(this_day);
        }
        let parts = parts(event.line, &local_time);
        for (index, text) in wrap(&parts, width).iter().enumerate() {
            if index == 0 {
                output.push_str(&format!(
                    "  {}  {:<KIND_WIDTH$}  {text}\n",
                    style.paint(Role::Dim, &event.first.format(TIME_FMT).unwrap_or_default()),
                    event.line.kind,
                ));
            } else {
                output.push_str(&format!("{:WORDS_COLUMN$}{text}\n", ""));
            }
        }
    }
    output
}

/// The line's parts, each printed after a `·`: its sentence, its details,
/// and `Allowed since rev N`.
fn parts(line: &Line, time: &dyn Fn(i64) -> String) -> Vec<String> {
    let text = |pieces: &[codewire_audit_text::Piece]| -> String {
        pieces
            .iter()
            .map(|piece| match piece {
                codewire_audit_text::Piece::Text(text) | codewire_audit_text::Piece::Code(text) => {
                    text.clone()
                }
                codewire_audit_text::Piece::Time(seconds) => time(*seconds),
            })
            .collect()
    };
    let mut parts = vec![text(&line.sentence)];
    parts.extend(line.details.iter().map(|detail| text(detail)));
    if let Some(revision) = line.allowed_since {
        parts.push(codewire_audit_text::allowed_since(revision));
    }
    parts
}

/// The parts joined by ` · `, in lines of at most `width` characters. A line
/// breaks after the last `·` that fits; with none, at the last word that
/// fits. A `·` stays with the word before it, so no line starts with one.
pub(super) fn wrap(parts: &[String], width: usize) -> Vec<String> {
    // Words, each with whether a `·` follows it.
    let mut words: Vec<(&str, bool)> = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let start = words.len();
        // A `·` inside a part, as in `2 vCPU · 4 GiB RAM`, is a break point
        // too, and stays with the word before it.
        for word in part.split(' ').filter(|word| !word.is_empty()) {
            let in_part = words.len() > start;
            match words.last_mut() {
                Some(last) if word == "·" && in_part => last.1 = true,
                _ => words.push((word, false)),
            }
        }
        if index + 1 < parts.len()
            && words.len() > start
            && let Some(last) = words.last_mut()
        {
            last.1 = true;
        }
    }
    // The line of `words[start..end]`, ending in ` ·` when one follows it.
    let line = |start: usize, end: usize| -> String {
        let mut text = String::new();
        for (index, (word, dot)) in words[start..end].iter().enumerate() {
            if index > 0 {
                text.push(' ');
            }
            text.push_str(word);
            if *dot {
                text.push_str(" ·");
            }
        }
        text
    };
    let fits = |start: usize, end: usize| line(start, end).chars().count() <= width;
    let mut lines = Vec::new();
    let mut start = 0;
    while start < words.len() {
        let mut end = start + 1;
        while end < words.len() && fits(start, end + 1) {
            end += 1;
        }
        if end < words.len()
            && let Some(dot) = (start..end).rev().find(|&index| words[index].1)
        {
            end = dot + 1;
        }
        lines.push(line(start, end));
        start = end;
    }
    lines
}

/// How a range reads: `the last 7 days`, `the last hour`, or since a time.
pub(crate) fn range_words(range: &super::Range) -> String {
    match range {
        super::Range::Last(duration) => {
            let hours = duration.whole_hours();
            let minutes = duration.whole_minutes();
            if hours >= 24 && hours % 24 == 0 {
                match hours / 24 {
                    1 => "the last day".to_owned(),
                    days => format!("the last {days} days"),
                }
            } else if hours >= 1 && minutes % 60 == 0 {
                match hours {
                    1 => "the last hour".to_owned(),
                    hours => format!("the last {hours} hours"),
                }
            } else {
                format!("the last {minutes} minutes")
            }
        }
        super::Range::Since(time) => {
            const SINCE_FMT: &[time::format_description::FormatItem<'_>] =
                time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
            format!(
                "since {}",
                crate::time_util::to_local(*time)
                    .format(SINCE_FMT)
                    .unwrap_or_default()
            )
        }
    }
}

/// `refused`, `access or credential`: the kinds as a filter names them.
pub(super) fn kinds_words(kinds: &[super::KindArg]) -> String {
    let words: Vec<&str> = kinds
        .iter()
        .map(|kind| match kind {
            super::KindArg::Credentials => "credential",
            other => other.name(),
        })
        .collect();
    match words.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// The range line under the events.
pub(super) fn showing(kinds: &[super::KindArg], range: &super::Range) -> String {
    if kinds.is_empty() {
        format!("Showing {}.", range_words(range))
    } else {
        format!(
            "Showing {} events from {}.",
            kinds_words(kinds),
            range_words(range)
        )
    }
}

/// What an empty answer says.
pub(super) fn nothing(environment: &str, kinds: &[super::KindArg], range: &super::Range) -> String {
    if kinds.is_empty() {
        format!(
            "Nothing recorded for {environment} in {}.",
            range_words(range)
        )
    } else {
        format!(
            "No {} events for {environment} in {}.",
            kinds_words(kinds),
            range_words(range)
        )
    }
}
