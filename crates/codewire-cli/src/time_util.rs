//! Timestamp parsing, formatting, and local-offset helpers built on `time`.

use time::format_description::FormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

const RFC3339_SECS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
const RFC3339_MILLIS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");
const RFC3339_MICROS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z");
const RFC3339_NANOS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");
const POSTGRES_SECS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]+00");
const POSTGRES_MILLIS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3]+00");
const POSTGRES_MICROS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:6]+00");
const POSTGRES_NANOS: &[FormatItem<'_>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:9]+00");

pub(crate) fn from_unix_timestamp_checked(seconds: i64, nanos: u32) -> Option<OffsetDateTime> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    let total_nanos = i128::from(seconds)
        .checked_mul(1_000_000_000)?
        .checked_add(i128::from(nanos))?;
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).ok()
}

pub(crate) fn from_unix_timestamp_millis(unix_ms: i64) -> Option<OffsetDateTime> {
    let total_nanos = i128::from(unix_ms).checked_mul(1_000_000)?;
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

pub(crate) fn format_rfc3339_millis(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(RFC3339_MILLIS)
        .unwrap_or_default()
}

pub(crate) fn format_rfc3339_micros(dt: OffsetDateTime) -> String {
    dt.to_offset(UtcOffset::UTC)
        .format(RFC3339_MICROS)
        .unwrap_or_default()
}

pub(crate) fn format_rfc3339_auto_si(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    let nanos = utc.nanosecond();
    let fmt = if nanos == 0 {
        RFC3339_SECS
    } else if nanos.is_multiple_of(1_000_000) {
        RFC3339_MILLIS
    } else if nanos.is_multiple_of(1_000) {
        RFC3339_MICROS
    } else {
        RFC3339_NANOS
    };
    utc.format(fmt).unwrap_or_default()
}

pub(crate) fn format_postgres_text(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    let nanos = utc.nanosecond();
    let fmt = if nanos == 0 {
        POSTGRES_SECS
    } else if nanos.is_multiple_of(1_000_000) {
        POSTGRES_MILLIS
    } else if nanos.is_multiple_of(1_000) {
        POSTGRES_MICROS
    } else {
        POSTGRES_NANOS
    };
    utc.format(fmt).unwrap_or_default()
}

#[cfg(unix)]
pub(crate) fn local_offset_at(unix_secs: i64) -> UtcOffset {
    #[allow(clippy::useless_conversion)]
    let Some(time_t) = libc::time_t::try_from(unix_secs).ok() else {
        return UtcOffset::UTC;
    };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `localtime_r` writes into our stack-allocated `tm` buffer and
    // returns null on error.
    let ptr = unsafe { libc::localtime_r(&time_t, &mut tm) };
    if ptr.is_null() {
        return UtcOffset::UTC;
    }
    i32::try_from(tm.tm_gmtoff)
        .ok()
        .and_then(|secs| UtcOffset::from_whole_seconds(secs).ok())
        .unwrap_or(UtcOffset::UTC)
}

#[cfg(not(unix))]
pub(crate) fn local_offset_at(_unix_secs: i64) -> UtcOffset {
    UtcOffset::UTC
}

pub(crate) fn to_local(dt: OffsetDateTime) -> OffsetDateTime {
    dt.to_offset(local_offset_at(dt.unix_timestamp()))
}

pub(crate) fn local_from_primitive(naive: PrimitiveDateTime) -> Option<OffsetDateTime> {
    let guess = naive.assume_utc().unix_timestamp();
    let off1 = local_offset_at(guess);
    let cand1 = naive.assume_offset(off1);
    let off2 = local_offset_at(cand1.unix_timestamp());
    if off2 == off1 {
        return Some(cand1);
    }
    let cand2 = naive.assume_offset(off2);
    (local_offset_at(cand2.unix_timestamp()) == off2).then_some(cand2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_and_postgres_formatting_preserve_precision_parity() {
        let whole = from_unix_timestamp_checked(1_781_870_400, 0).unwrap();
        assert_eq!(format_rfc3339_secs(whole), "2026-06-19T12:00:00Z");
        assert_eq!(format_rfc3339_millis(whole), "2026-06-19T12:00:00.000Z");
        assert_eq!(format_rfc3339_micros(whole), "2026-06-19T12:00:00.000000Z");
        assert_eq!(format_rfc3339_auto_si(whole), "2026-06-19T12:00:00Z");
        assert_eq!(format_postgres_text(whole), "2026-06-19 12:00:00+00");

        let millis = from_unix_timestamp_checked(1_781_870_400, 250_000_000).unwrap();
        assert_eq!(format_rfc3339_secs(millis), "2026-06-19T12:00:00Z");
        assert_eq!(format_rfc3339_millis(millis), "2026-06-19T12:00:00.250Z");
        assert_eq!(format_rfc3339_auto_si(millis), "2026-06-19T12:00:00.250Z");
        assert_eq!(format_postgres_text(millis), "2026-06-19 12:00:00.250+00");

        let micros = from_unix_timestamp_checked(1_781_870_400, 250_123_000).unwrap();
        assert_eq!(
            format_rfc3339_auto_si(micros),
            "2026-06-19T12:00:00.250123Z"
        );
        assert_eq!(
            format_postgres_text(micros),
            "2026-06-19 12:00:00.250123+00"
        );

        let nanos = from_unix_timestamp_checked(1_781_870_400, 123_456_789).unwrap();
        assert_eq!(
            format_rfc3339_auto_si(nanos),
            "2026-06-19T12:00:00.123456789Z"
        );
        assert_eq!(
            format_postgres_text(nanos),
            "2026-06-19 12:00:00.123456789+00"
        );

        assert!(from_unix_timestamp_checked(1_781_870_400, 1_000_000_000).is_none());
        assert!(from_unix_timestamp_checked(i64::MAX, 0).is_none());
    }

    #[test]
    fn parse_rfc3339_normalizes_offsets_to_utc() {
        let parsed = parse_rfc3339_utc("2026-06-19T14:00:00.25+02:00").unwrap();
        assert_eq!(parsed.offset(), UtcOffset::UTC);
        assert_eq!(format_rfc3339_millis(parsed), "2026-06-19T12:00:00.250Z");
        assert!(parse_rfc3339_utc("not-a-timestamp").is_none());
    }
}
