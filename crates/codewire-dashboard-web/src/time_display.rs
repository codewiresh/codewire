use time::format_description::FormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, OffsetDateTime, PrimitiveDateTime, UtcOffset};

const RFC3339_SECS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
const RFC3339_MILLIS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");
const RFC3339_NANOS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");
const NAIVE_ISO_DATETIME: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]");
const NAIVE_SPACE_DATETIME: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]]");
const ISO_DATE: &[FormatItem<'_>] = format_description!("[year]-[month]-[day]");

pub(crate) fn from_unix_timestamp_checked(seconds: i64, nanos: u32) -> Option<OffsetDateTime> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    let total_nanos = i128::from(seconds)
        .checked_mul(1_000_000_000)?
        .checked_add(i128::from(nanos))?;
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
}

pub(crate) fn parse_rfc3339_utc(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .map(|dt| dt.to_offset(UtcOffset::UTC))
}

pub(crate) fn format_rfc3339_secs(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(RFC3339_SECS)
        .unwrap_or_default()
}

pub(crate) fn format_rfc3339_secs_from_unix(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .map(format_rfc3339_secs)
        .unwrap_or_default()
}

pub(crate) fn format_rfc3339_millis(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(RFC3339_MILLIS)
        .unwrap_or_default()
}

pub(crate) fn format_rfc3339_nanos(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(RFC3339_NANOS)
        .unwrap_or_default()
}

pub(crate) fn now_unix_millis() -> u64 {
    let millis = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    u64::try_from(millis).unwrap_or(0)
}

/// Format a Unix timestamp as the stable English date used by the legacy
/// dashboard without adding a browser/runtime locale dependency.
pub(crate) fn calendar_date(seconds: i64) -> String {
    let (year, month, day) = civil_date(seconds.div_euclid(86_400));
    format!("{} {day}, {year}", month_name(month))
}

pub(crate) fn calendar_date_from_iso(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return calendar_date(parsed.unix_timestamp());
    }
    for format in [NAIVE_ISO_DATETIME, NAIVE_SPACE_DATETIME] {
        if let Ok(parsed) = PrimitiveDateTime::parse(trimmed, format) {
            return calendar_date(parsed.assume_utc().unix_timestamp());
        }
    }
    if let Ok(parsed) = Date::parse(trimmed, ISO_DATE) {
        return calendar_date(parsed.midnight().assume_utc().unix_timestamp());
    }
    trimmed.to_owned()
}

pub(crate) fn calendar_datetime(seconds: i64) -> String {
    let (year, month, day) = civil_date(seconds.div_euclid(86_400));
    let seconds_in_day = seconds.rem_euclid(86_400);
    let hour = seconds_in_day / 3_600;
    let minute = seconds_in_day % 3_600 / 60;
    format!(
        "{} {day}, {year}, {hour:02}:{minute:02} UTC",
        month_name(month)
    )
}

// Howard Hinnant's civil-from-days algorithm, adapted to an epoch-day input.
fn civil_date(days_since_epoch: i64) -> (i64, u32, u32) {
    let days = days_since_epoch + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_piece = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_piece + 2) / 5 + 1;
    let month = month_piece + if month_piece < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month as u32, day as u32)
}

fn month_name(month: u32) -> &'static str {
    match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_timestamps_have_stable_english_display_values() {
        assert_eq!(calendar_date(0), "Jan 1, 1970");
        assert_eq!(calendar_date(1_704_067_200), "Jan 1, 2024");
        assert_eq!(calendar_datetime(1_704_112_140), "Jan 1, 2024, 12:29 UTC");
        assert_eq!(calendar_datetime(-60), "Dec 31, 1969, 23:59 UTC");
    }

    #[test]
    fn iso_and_naive_timestamps_format_as_calendar_dates() {
        assert_eq!(
            calendar_date_from_iso("2026-11-14T17:55:20.718732"),
            "Nov 14, 2026"
        );
        assert_eq!(
            calendar_date_from_iso("2026-11-02T09:14:00Z"),
            "Nov 2, 2026"
        );
        assert_eq!(calendar_date_from_iso("2026-09-08T12:00:00"), "Sep 8, 2026");
        assert_eq!(calendar_date_from_iso("2026-11-14"), "Nov 14, 2026");
        assert_eq!(calendar_date_from_iso(""), "");
        assert_eq!(calendar_date_from_iso("not-a-date"), "not-a-date");
    }

    #[test]
    fn rfc3339_formatting_and_parsing_preserve_precision_and_bounds() {
        let dt = from_unix_timestamp_checked(1_781_870_400, 123_456_789).unwrap();
        assert_eq!(format_rfc3339_secs(dt), "2026-06-19T12:00:00Z");
        assert_eq!(format_rfc3339_millis(dt), "2026-06-19T12:00:00.123Z");
        assert_eq!(format_rfc3339_nanos(dt), "2026-06-19T12:00:00.123456789Z");

        let parsed = parse_rfc3339_utc("2026-10-06T12:00:00.25+02:00").unwrap();
        assert_eq!(parsed.offset(), UtcOffset::UTC);
        assert_eq!(format_rfc3339_millis(parsed), "2026-10-06T10:00:00.250Z");
        assert_eq!(format_rfc3339_secs(parsed), "2026-10-06T10:00:00Z");

        assert!(from_unix_timestamp_checked(1_781_870_400, 1_000_000_000).is_none());
        assert!(from_unix_timestamp_checked(i64::MAX, 0).is_none());
        assert!(parse_rfc3339_utc("not-a-timestamp").is_none());
    }
}
