//! Output serialization: stable pretty JSON with UTF-8 + LF, atomic-ish file
//! replacement, SHA-256 inventory digest, and summary size trimming (<=50KB).

use crate::error::{CoreError, CoreResult};
use crate::model::ScanOutcome;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SUMMARY_BYTES: usize = 50 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_seconds(secs)
}

pub fn format_unix_seconds(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

pub fn pretty_json<T: serde::Serialize>(value: &T) -> CoreResult<Vec<u8>> {
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| CoreError::io(format!("JSON serialization failed: {e}")))?;
    s.push('\n');
    Ok(s.into_bytes())
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::io(format!("output path has no parent: {}", path.display())))?;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());
    let tmp = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes)
        .map_err(|e| CoreError::io(format!("cannot write {}: {e}", tmp.display())))?;
    if path.exists() {
        std::fs::remove_file(path)
            .map_err(|e| CoreError::io(format!("cannot replace {}: {e}", path.display())))?;
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| CoreError::io(format!("cannot rename {}: {e}", path.display())))?;
    Ok(())
}

/// Write pretty JSON (UTF-8 no BOM, LF, trailing newline) atomically.
pub fn write_json_file<T: serde::Serialize>(path: &Path, value: &T) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CoreError::usage(format!("cannot create directory {}: {e}", parent.display())))?;
    }
    let bytes = pretty_json(value)?;
    write_atomic(path, &bytes)
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CoreError::usage(format!("cannot create directory {}: {e}", parent.display())))?;
    }
    write_atomic(path, bytes)
}

/// Write inventory.json then the largest summary fitting <=50KB. Returns the
/// SHA-256 of the exact inventory bytes written.
pub fn write_scan_outputs(out_dir: &Path, outcome: &ScanOutcome) -> CoreResult<String> {
    let inv_bytes = pretty_json(&outcome.inventory)?;
    let inv_sha = sha256_hex(&inv_bytes);
    write_atomic(&out_dir.join("inventory.json"), &inv_bytes)?;

    let mut chosen: Option<Vec<u8>> = None;
    for top_n in [20usize, 10, 5, 1] {
        let summary = outcome.build_summary(top_n, &inv_sha);
        let bytes = pretty_json(&summary)?;
        if bytes.len() <= MAX_SUMMARY_BYTES {
            chosen = Some(bytes);
            break;
        }
    }
    let summary_bytes = chosen.unwrap_or_else(|| {
        // Even top_n=1 exceeded 50KB (only possible with extremely long paths).
        // Keep the smallest summary rather than silently omitting the file.
        let summary = outcome.build_summary(1, &inv_sha);
        pretty_json(&summary).unwrap_or_else(|_| b"{}\n".to_vec())
    });
    write_atomic(&out_dir.join("summary.json"), &summary_bytes)?;
    Ok(inv_sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch_and_known_timestamp() {
        assert_eq!(format_unix_seconds(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_seconds(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_unix_seconds(86_400), "1970-01-02T00:00:00Z");
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}