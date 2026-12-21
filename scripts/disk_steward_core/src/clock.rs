//! Minimal UTC RFC3339 clock helpers (no third-party dependency), sufficient
//! for plan/approval timestamps produced by this tool and the Python prototype.

use crate::output::format_unix_seconds;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PLAN_TTL_SECONDS: i64 = 24 * 3600;
pub const APPROVAL_TTL_SECONDS: i64 = 2 * 3600;
pub const FUTURE_SKEW_SECONDS: i64 = 5 * 60;

pub fn utc_now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn utc_now_rfc3339() -> String {
    format_unix_seconds(utc_now_seconds().max(0) as u64)
}

pub fn iso_from_seconds(secs: i64) -> String {
    format_unix_seconds(secs.max(0) as u64)
}

/// Howard Hinnant's days-from-civil algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m as i64 - 3 } else { m as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse `YYYY-MM-DDTHH:MM:SS` with optional fractional seconds and a `Z` or
/// `+HH:MM` / `-HH:MM` offset. Returns Unix seconds.
pub fn parse_rfc3339_seconds(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.len() < 20 {
        return Err(format!("invalid timestamp: {raw}"));
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b' ') || bytes[13] != b':' || bytes[16] != b':' {
        return Err(format!("invalid timestamp: {raw}"));
    }
    let year: i64 = s[0..4].parse().map_err(|_| format!("invalid year: {raw}"))?;
    let month: u32 = s[5..7].parse().map_err(|_| format!("invalid month: {raw}"))?;
    let day: u32 = s[8..10].parse().map_err(|_| format!("invalid day: {raw}"))?;
    let hour: u32 = s[11..13].parse().map_err(|_| format!("invalid hour: {raw}"))?;
    let minute: u32 = s[14..16].parse().map_err(|_| format!("invalid minute: {raw}"))?;
    let second: u32 = s[17..19].parse().map_err(|_| format!("invalid second: {raw}"))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err(format!("timestamp out of range: {raw}"));
    }
    let mut rest = &s[19..];
    if rest.starts_with('.') {
        let digits = rest[1..].chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return Err(format!("invalid fractional seconds: {raw}"));
        }
        rest = &rest[1 + digits..];
    }
    let offset: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('+') { 1 } else { -1 };
        let oh: i64 = rest[1..3].parse().map_err(|_| format!("invalid offset: {raw}"))?;
        let om: i64 = rest[4..6].parse().map_err(|_| format!("invalid offset: {raw}"))?;
        if oh > 23 || om > 59 {
            return Err(format!("offset out of range: {raw}"));
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(format!("invalid timezone: {raw}"));
    };
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour as i64 * 3600 + minute as i64 * 60 + second as i64))
        .ok_or_else(|| format!("timestamp overflow: {raw}"))?;
    secs.checked_sub(offset).ok_or_else(|| format!("timestamp overflow: {raw}"))
}

pub fn check_plan_ttl(created_at: &str, now: i64) -> Result<(), String> {
    let created = parse_rfc3339_seconds(created_at)
        .map_err(|e| format!("invalid plan created_at: {e}"))?;
    if now < created - FUTURE_SKEW_SECONDS {
        return Err("plan created_at is in the future".to_string());
    }
    if now - created > PLAN_TTL_SECONDS {
        return Err("plan expired (24h TTL)".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_parse_roundtrip() {
        assert_eq!(parse_rfc3339_seconds("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_rfc3339_seconds("2023-11-14T22:13:20Z").unwrap(), 1_700_000_000);
        assert_eq!(parse_rfc3339_seconds("2023-11-15T06:13:20+08:00").unwrap(), 1_700_000_000);
        assert_eq!(iso_from_seconds(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn rejects_invalid_timestamps() {
        for raw in ["", "2026-13-01T00:00:00Z", "2026-12-20 18:00", "not-a-time", "2026-12-20T00:00:00+25:00"] {
            assert!(parse_rfc3339_seconds(raw).is_err(), "raw={raw}");
        }
    }

    #[test]
    fn plan_ttl_checks_future_and_expired() {
        let created = 1_700_000_000;
        let ts = iso_from_seconds(created);
        assert!(check_plan_ttl(&ts, created + 10).is_ok());
        assert!(check_plan_ttl(&ts, created - 300).is_ok());
        assert!(check_plan_ttl(&ts, created - 301).is_err());
        assert!(check_plan_ttl(&ts, created + PLAN_TTL_SECONDS + 1).is_err());
    }
}