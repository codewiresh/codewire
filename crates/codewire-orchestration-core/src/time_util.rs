//! Shared UTC date/time formatting, parsing, and serde helpers built on `time`.

use serde::{Deserialize, Deserializer, Serializer};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

pub fn utc_naive_now() -> PrimitiveDateTime {
    to_primitive_utc(OffsetDateTime::now_utc())
}

pub fn to_primitive_utc(t: OffsetDateTime) -> PrimitiveDateTime {
    let utc = t.to_offset(UtcOffset::UTC);
    PrimitiveDateTime::new(utc.date(), utc.time())
}

pub fn from_unix_timestamp_parts(secs: i64, nanos: u32) -> Option<OffsetDateTime> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    let total_nanos = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
}

pub fn from_unix_timestamp_millis(millis: i64) -> Option<OffsetDateTime> {
    let total_nanos = i128::from(millis) * 1_000_000;
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
}

pub fn from_unix_timestamp_micros(micros: i64) -> Option<OffsetDateTime> {
    let total_nanos = i128::from(micros) * 1_000;
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
}

pub fn unix_timestamp_millis(t: OffsetDateTime) -> i64 {
    (t.unix_timestamp_nanos() / 1_000_000) as i64
}

pub fn unix_timestamp_micros(t: OffsetDateTime) -> i64 {
    (t.unix_timestamp_nanos() / 1_000) as i64
}

pub fn parse_rfc3339_utc(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(s, &Rfc3339).map(|dt| dt.to_offset(UtcOffset::UTC))
}

pub fn month_start_utc(now: OffsetDateTime) -> OffsetDateTime {
    let utc = now.to_offset(UtcOffset::UTC);
    let date = Date::from_calendar_date(utc.year(), utc.month(), 1).expect("valid month start");
    OffsetDateTime::new_utc(date, Time::MIDNIGHT)
}

pub fn truncate_to_hour_utc(t: OffsetDateTime) -> OffsetDateTime {
    let utc = t.to_offset(UtcOffset::UTC);
    let time = Time::from_hms(utc.hour(), 0, 0).expect("valid hour");
    OffsetDateTime::new_utc(utc.date(), time)
}

pub fn truncate_to_millis(t: OffsetDateTime) -> OffsetDateTime {
    let rem = t.nanosecond() % 1_000_000;
    t.replace_nanosecond(t.nanosecond() - rem)
        .expect("valid truncated nanosecond")
}

pub fn truncate_to_micros(t: OffsetDateTime) -> OffsetDateTime {
    let rem = t.nanosecond() % 1_000;
    t.replace_nanosecond(t.nanosecond() - rem)
        .expect("valid truncated nanosecond")
}

pub fn non_negative_std_duration(d: time::Duration) -> std::time::Duration {
    std::time::Duration::try_from(d).unwrap_or_default()
}

pub fn format_rfc3339(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format_primitive_utc_rfc3339(PrimitiveDateTime::new(utc.date(), utc.time()))
}

pub fn format_rfc3339_secs(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format_primitive_utc_rfc3339_secs(PrimitiveDateTime::new(utc.date(), utc.time()))
}

pub fn format_rfc3339_micros(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.microsecond(),
    )
}

pub fn format_rfc3339_nanos(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.nanosecond(),
    )
}

pub fn format_primitive_utc_rfc3339_secs(t: PrimitiveDateTime) -> String {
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

pub fn format_primitive_utc_rfc3339(t: PrimitiveDateTime) -> String {
    format!("{}Z", format_primitive_iso(t))
}

pub fn format_primitive_iso(t: PrimitiveDateTime) -> String {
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
    if nanos == 0 {
        base
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{base}.{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!("{base}.{:06}", nanos / 1_000)
    } else {
        format!("{base}.{nanos:09}")
    }
}

/// Parses an ISO-8601 naive datetime (`YYYY-MM-DDTHH:MM:SS[.fff...]`) or
/// space-separated Postgres text timestamp (`YYYY-MM-DD HH:MM:SS[.fff...]`).
pub fn parse_primitive_iso_or_space(s: &str) -> Result<PrimitiveDateTime, String> {
    let normalized = s.trim();
    let (date_str, time_str) = normalized
        .split_once('T')
        .or_else(|| normalized.split_once('t'))
        .or_else(|| normalized.split_once(' '))
        .ok_or_else(|| format!("invalid timestamp {s:?}"))?;
    let mut date_parts = date_str.split('-');
    let year: i32 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid year in {s:?}"))?;
    let month_num: u8 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid month in {s:?}"))?;
    let day: u8 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid day in {s:?}"))?;
    if date_parts.next().is_some() {
        return Err(format!("trailing date components in {s:?}"));
    }
    let month = Month::try_from(month_num).map_err(|_| format!("invalid month in {s:?}"))?;
    let date =
        Date::from_calendar_date(year, month, day).map_err(|_| format!("invalid date in {s:?}"))?;

    let (hms_str, frac_str) = match time_str.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_str, None),
    };
    let mut time_parts = hms_str.split(':');
    let hour: u8 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid hour in {s:?}"))?;
    let minute: u8 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid minute in {s:?}"))?;
    let second: u8 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("invalid second in {s:?}"))?;
    if time_parts.next().is_some() {
        return Err(format!("trailing time components in {s:?}"));
    }
    let nanos: u32 = match frac_str {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid fractional seconds in {s:?}"));
            }
            let mut buf = [b'0'; 9];
            buf[..frac.len()].copy_from_slice(frac.as_bytes());
            std::str::from_utf8(&buf)
                .ok()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("invalid fractional seconds in {s:?}"))?
        }
    };
    let time = Time::from_hms_nano(hour, minute, second, nanos)
        .map_err(|_| format!("invalid time in {s:?}"))?;
    Ok(PrimitiveDateTime::new(date, time))
}

pub fn serialize_primitive_iso<S: Serializer>(
    t: &PrimitiveDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format_primitive_iso(*t))
}

pub fn serialize_primitive_iso_option<S: Serializer>(
    t: &Option<PrimitiveDateTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match t {
        Some(value) => serialize_primitive_iso(value, serializer),
        None => serializer.serialize_none(),
    }
}

pub mod serde_primitive_iso_option {
    use super::*;

    pub fn serialize<S: Serializer>(
        t: &Option<PrimitiveDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serialize_primitive_iso_option(t, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PrimitiveDateTime>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|s| parse_primitive_iso_or_space(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

pub fn format_short_month_day_hm_utc(t: OffsetDateTime) -> String {
    let utc = t.to_offset(UtcOffset::UTC);
    format!(
        "{} {} {:02}:{:02} UTC",
        month_abbrev(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
    )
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
