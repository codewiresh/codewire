//! Shared UTC date/time formatting and serde helpers built on `time`.

use serde::Serializer;
use time::{Month, OffsetDateTime, PrimitiveDateTime, UtcOffset};

pub(crate) fn utc_naive_now() -> PrimitiveDateTime {
    let now = OffsetDateTime::now_utc();
    PrimitiveDateTime::new(now.date(), now.time())
}

pub(crate) fn format_rfc3339_secs(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    )
}

pub(crate) fn format_primitive_utc_rfc3339_secs(t: PrimitiveDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
    )
}

/// Formats a UTC `PrimitiveDateTime` as an ISO-8601 string
/// (`YYYY-MM-DDTHH:MM:SS`, plus fractional seconds when non-zero).
pub(crate) fn serialize_primitive_iso<S: Serializer>(
    t: &PrimitiveDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
    );
    let nanos = t.nanosecond();
    let formatted = if nanos == 0 {
        base
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{base}.{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!("{base}.{:06}", nanos / 1_000)
    } else {
        format!("{base}.{nanos:09}")
    };
    serializer.serialize_str(&formatted)
}

pub(crate) fn format_utc_ymdhms(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    )
}

pub(crate) fn format_utc_hm(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!("{:02}:{:02}", utc.hour(), utc.minute())
}

pub(crate) fn format_human_utc(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{} {} {:04}, {:02}:{:02}:{:02} UTC",
        utc.day(),
        month_abbrev(utc.month()),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    )
}

pub(crate) fn format_day_month_full(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!("{} {}", utc.day(), month_name(utc.month()))
}

pub(crate) fn format_month_day_year(t: PrimitiveDateTime) -> String {
    format!("{} {}, {:04}", month_name(t.month()), t.day(), t.year())
}

fn month_abbrev(month: Month) -> &'static str {
    match month {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    }
}

fn month_name(month: Month) -> &'static str {
    match month {
        Month::January => "January",
        Month::February => "February",
        Month::March => "March",
        Month::April => "April",
        Month::May => "May",
        Month::June => "June",
        Month::July => "July",
        Month::August => "August",
        Month::September => "September",
        Month::October => "October",
        Month::November => "November",
        Month::December => "December",
    }
}
