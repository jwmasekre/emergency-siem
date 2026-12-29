//! Timestamp parsing. Everything is normalised to microseconds since the epoch, UTC.

use chrono::{DateTime, Datelike, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;

/// How to interpret timestamps that don't say enough on their own.
#[derive(Clone, Copy, Debug)]
pub struct TimeCtx {
    /// Zone applied to timestamps without an offset.
    pub tz: Tz,
    /// Year for formats that omit it (RFC 3164). None = infer from `not_after`.
    pub year: Option<i32>,
    /// Latest plausible time (the file's mtime plus slack), used to infer the year.
    pub not_after: NaiveDateTime,
}

impl TimeCtx {
    pub fn new(tz: Tz, year: Option<i32>, file_mtime: DateTime<Utc>) -> Self {
        Self { tz, year, not_after: file_mtime.naive_utc() + chrono::Duration::days(2) }
    }

    fn local(&self, n: NaiveDateTime) -> i64 {
        if self.tz == Tz::UTC {
            return n.and_utc().timestamp_micros();
        }
        match self.tz.from_local_datetime(&n) {
            LocalResult::Single(t) | LocalResult::Ambiguous(t, _) => t.timestamp_micros(),
            // inside a spring-forward gap: such a wall time never existed, so keep the digits
            LocalResult::None => n.and_utc().timestamp_micros(),
        }
    }

    fn infer_year(&self, month: u32, day: u32, h: u32, m: u32, s: u32, us: u32) -> Option<NaiveDateTime> {
        let build = |y| NaiveDate::from_ymd_opt(y, month, day)?.and_hms_micro_opt(h, m, s, us);
        if let Some(y) = self.year {
            return build(y);
        }
        // newest year that isn't in the future relative to the file (8 covers leap days)
        (0..=8).filter_map(|back| build(self.not_after.year() - back)).find(|t| *t <= self.not_after)
    }
}

fn digits(b: &[u8]) -> Option<u32> {
    if b.is_empty() || b.len() > 9 {
        return None;
    }
    b.iter().try_fold(0u32, |a, c| c.is_ascii_digit().then(|| a * 10 + (c - b'0') as u32))
}

/// `hh:mm:ss[.frac]` -> (h, m, s, micros, bytes consumed)
fn clock(b: &[u8]) -> Option<(u32, u32, u32, u32, usize)> {
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let (h, m, s) = (digits(&b[..2])?, digits(&b[3..5])?, digits(&b[6..8])?);
    let mut n = 8;
    let mut us = 0;
    if b.len() > 9 && (b[8] == b'.' || b[8] == b',') && b[9].is_ascii_digit() {
        n = 9;
        let mut scale = 100_000;
        while n < b.len() && b[n].is_ascii_digit() {
            us += (b[n] - b'0') as u32 * scale;
            scale /= 10;
            n += 1;
        }
    }
    Some((h, m, s.min(59), us, n))
}

/// ISO-8601-like timestamp at the start of `s`: `YYYY-MM-DD[T ]hh:mm:ss[.frac][ ][Z|UTC|+hh:mm]`.
/// Also accepts `/` date separators and a tab between date and time (Kiwi).
pub fn iso_prefix(s: &str, ctx: &TimeCtx) -> Option<(i64, usize)> {
    let b = s.as_bytes();
    if b.len() < 19 || (b[4] != b'-' && b[4] != b'/') || b[7] != b[4] || !matches!(b[10], b'T' | b't' | b' ' | b'\t') {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(digits(&b[..4])? as i32, digits(&b[5..7])?, digits(&b[8..10])?)?;
    let (h, m, sec, us, n) = clock(&b[11..])?;
    let naive = date.and_hms_micro_opt(h, m, sec, us)?;
    let mut end = 11 + n;
    if let Some((offset, used)) = offset(&b[end..]) {
        end += used;
        return Some((naive.and_utc().timestamp_micros() - offset * 1_000_000, end));
    }
    if b[end..].starts_with(b" UTC") || b[end..].starts_with(b" GMT") {
        end += 4;
        return Some((naive.and_utc().timestamp_micros(), end));
    }
    Some((ctx.local(naive), end))
}

/// `Z`, `+hh:mm`, `+hhmm` -> (seconds east, bytes used)
fn offset(b: &[u8]) -> Option<(i64, usize)> {
    match b.first()? {
        b'Z' | b'z' => Some((0, 1)),
        sign @ (b'+' | b'-') if b.len() >= 5 => {
            let (mm, used) = if b[3] == b':' { (b.get(4..6)?, 6) } else { (b.get(3..5)?, 5) };
            let secs = digits(&b[1..3])? as i64 * 3600 + digits(mm)? as i64 * 60;
            Some((if *sign == b'-' { -secs } else { secs }, used))
        }
        _ => None,
    }
}

/// BSD timestamp at the start of `s`: `Mmm dd [yyyy] hh:mm:ss[.frac]`.
pub fn bsd_prefix(s: &str, ctx: &TimeCtx) -> Option<(i64, usize)> {
    let b = s.as_bytes();
    if b.len() < 14 || b[3] != b' ' {
        return None;
    }
    const MONTHS: [&[u8; 3]; 12] =
        [b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov", b"dec"];
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(&b[..3]))? as u32 + 1;
    let mut i = 4;
    if b[i] == b' ' {
        i += 1;
    }
    let day_end = i + b[i..].iter().take(2).take_while(|c| c.is_ascii_digit()).count();
    let day = digits(&b[i..day_end])?;
    if b.get(day_end) != Some(&b' ') {
        return None;
    }
    i = day_end + 1;
    let mut year = None;
    if b.len() >= i + 5 && b[i + 4] == b' ' {
        if let Some(y) = digits(&b[i..i + 4]) {
            year = Some(y as i32);
            i += 5;
        }
    }
    let (h, m, sec, us, n) = clock(&b[i..])?;
    let naive = match year {
        Some(y) => NaiveDate::from_ymd_opt(y, month, day)?.and_hms_micro_opt(h, m, sec, us)?,
        None => ctx.infer_year(month, day, h, m, sec, us)?,
    };
    Some((ctx.local(naive), i + n))
}

/// Seconds, milliseconds, microseconds or nanoseconds since the epoch, told apart by magnitude.
fn epoch(s: &str) -> Option<i64> {
    let whole = s.split('.').next()?;
    if !(9..=19).contains(&whole.len()) || !whole.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: i64 = whole.parse().ok()?;
    Some(match whole.len() {
        ..=11 => (s.parse::<f64>().ok()? * 1e6) as i64,
        12..=14 => n.checked_mul(1000)?,
        15..=17 => n,
        _ => n / 1000,
    })
}

/// Parse a whole value, trying each known format.
pub fn auto(s: &str, ctx: &TimeCtx) -> Option<i64> {
    let s = s.trim().trim_matches(|c| c == '[' || c == ']');
    iso_prefix(s, ctx)
        .or_else(|| bsd_prefix(s, ctx))
        .map(|(t, _)| t)
        .or_else(|| epoch(s))
        .or_else(|| DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z").ok().map(|t| t.timestamp_micros()))
        .or_else(|| DateTime::parse_from_rfc2822(s).ok().map(|t| t.timestamp_micros()))
}

/// Parse with a user-supplied strftime format. A format without a year gets one inferred.
pub fn with_format(s: &str, format: &str, ctx: &TimeCtx) -> Option<i64> {
    let s = s.trim();
    if format == "auto" {
        return auto(s, ctx);
    }
    if format == "epoch" {
        return epoch(s);
    }
    if ["%z", "%:z", "%#z", "%+"].iter().any(|z| format.contains(z)) {
        return DateTime::parse_from_str(s, format).ok().map(|t| t.timestamp_micros());
    }
    let has_year = ["%Y", "%y", "%D", "%F", "%s", "%c", "%x", "%v"].iter().any(|y| format.contains(y));
    if has_year {
        return NaiveDateTime::parse_from_str(s, format).ok().map(|n| ctx.local(n));
    }
    // 2000 is a leap year, so Feb 29 parses
    let n = NaiveDateTime::parse_from_str(&format!("2000 {s}"), &format!("%Y {format}")).ok()?;
    use chrono::Timelike;
    let t = ctx.infer_year(n.month(), n.day(), n.hour(), n.minute(), n.second(), n.nanosecond() / 1000)?;
    Some(ctx.local(t))
}

/// Parse a time typed by the analyst (UTC): a date, or anything `auto` understands.
pub fn user_input(s: &str) -> Option<i64> {
    let s = s.trim();
    let ctx = TimeCtx::new(Tz::UTC, None, Utc::now());
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp_micros());
    }
    for f in ["%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"] {
        if let Ok(t) = NaiveDateTime::parse_from_str(s, f) {
            return Some(t.and_utc().timestamp_micros());
        }
    }
    auto(s, &ctx)
}

pub fn display(us: i64) -> String {
    match DateTime::<Utc>::from_timestamp_micros(us) {
        Some(t) if us % 1_000_000 == 0 => t.format("%Y-%m-%d %H:%M:%S").to_string(),
        Some(t) => t.format("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        None => us.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(tz: Tz) -> TimeCtx {
        TimeCtx::new(tz, None, "2026-01-02T00:00:00Z".parse().unwrap())
    }
    fn show(t: Option<i64>) -> String {
        t.map(display).unwrap_or_else(|| "none".into())
    }

    #[test]
    fn formats() {
        let c = ctx(Tz::UTC);
        assert_eq!(show(auto("2025-07-04T12:55:02.5-05:00", &c)), "2025-07-04 17:55:02.500000");
        assert_eq!(show(auto("2025-07-04 12:55:02 UTC", &c)), "2025-07-04 12:55:02");
        assert_eq!(show(auto("Jul  4 2024 12:55:02", &c)), "2024-07-04 12:55:02");
        assert_eq!(show(auto("1751633702", &c)), "2025-07-04 12:55:02");
        assert_eq!(show(auto("1751633702000", &c)), "2025-07-04 12:55:02");
        assert_eq!(show(auto("04/Jul/2025:12:55:02 +0000", &c)), "2025-07-04 12:55:02");
        assert_eq!(show(with_format("04.07.2025 12.55.02", "%d.%m.%Y %H.%M.%S", &c)), "2025-07-04 12:55:02");
        assert_eq!(show(with_format("0704 125502", "%m%d %H%M%S", &c)), "2025-07-04 12:55:02");
        assert_eq!(auto("not a time", &c), None);
        assert_eq!(auto("2025-13-40 99:99:99", &c), None);
    }

    #[test]
    fn missing_year_rolls_back_over_new_year() {
        let c = ctx(Tz::UTC);
        assert_eq!(show(auto("Dec 31 23:59:59", &c)), "2025-12-31 23:59:59");
        assert_eq!(show(auto("Jan  1 00:00:01", &c)), "2026-01-01 00:00:01");
        assert_eq!(show(auto("Feb 29 01:00:00", &c)), "2024-02-29 01:00:00");
    }

    #[test]
    fn named_zone_honours_dst() {
        let c = ctx(Tz::America__Chicago);
        assert_eq!(show(auto("2025-07-04 12:00:00", &c)), "2025-07-04 17:00:00");
        assert_eq!(show(auto("2025-12-04 12:00:00", &c)), "2025-12-04 18:00:00");
    }
}
