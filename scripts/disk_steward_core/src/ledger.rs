//! JSONL ledger append + CSV export (BOM, CRLF, formula-injection escaping).

use crate::error::{CoreError, CoreResult};
use crate::output::write_bytes_atomic;
use crate::path::{norm_key, parse_abs_path};
use serde_json::Value;
use std::io::Write;
use std::path::Path;

pub const LEDGER_FIELDS: [&str; 11] = [
    "timestamp_utc",
    "batch_id",
    "plan_hash",
    "approval_hash",
    "candidate_id",
    "path",
    "size_bytes",
    "risk",
    "action",
    "status",
    "message",
];

/// Serialize an event object with the fixed 11-column field order first,
/// followed by any extra fields (sorted for stability). This mirrors the
/// Python prototype's insertion-ordered JSONL ledger.
fn serialize_event_ordered(event: &Value) -> CoreResult<String> {
    let obj = event
        .as_object()
        .ok_or_else(|| CoreError::io("ledger event must be an object"))?;
    let mut parts: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for field in LEDGER_FIELDS {
        if let Some(v) = obj.get(field) {
            let k = serde_json::to_string(field)
                .map_err(|e| CoreError::io(format!("ledger serialization failed: {e}")))?;
            let val = serde_json::to_string(v)
                .map_err(|e| CoreError::io(format!("ledger serialization failed: {e}")))?;
            parts.push(format!("{k}:{val}"));
            seen.insert(field);
        }
    }
    let mut extras: Vec<&String> = obj.keys().filter(|k| !seen.contains(k.as_str())).collect();
    extras.sort();
    for field in extras {
        let k = serde_json::to_string(field)
            .map_err(|e| CoreError::io(format!("ledger serialization failed: {e}")))?;
        let val = serde_json::to_string(&obj[field])
            .map_err(|e| CoreError::io(format!("ledger serialization failed: {e}")))?;
        parts.push(format!("{k}:{val}"));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

pub fn append_ledger(path: &Path, event: &Value) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CoreError::usage(format!("cannot create ledger directory: {e}")))?;
    }
    let mut line = serialize_event_ordered(event)?;
    line.push('\n');
    let mut fh = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| CoreError::usage(format!("cannot open ledger {}: {e}", path.display())))?;
    fh.write_all(line.as_bytes())
        .map_err(|e| CoreError::usage(format!("cannot write ledger {}: {e}", path.display())))?;
    fh.flush()
        .map_err(|e| CoreError::usage(format!("cannot flush ledger {}: {e}", path.display())))?;
    fh.sync_all()
        .map_err(|e| CoreError::usage(format!("cannot sync ledger {}: {e}", path.display())))?;
    Ok(())
}

fn csv_escape(field: &str, formula_guard: bool) -> String {
    let mut s = field.to_string();
    if formula_guard && s.starts_with(['=', '+', '-', '@']) {
        s = format!("'{s}");
    }
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn export_ledger(ledger_raw: &str, out_raw: &str) -> CoreResult<usize> {
    let src_s = parse_abs_path(ledger_raw)?;
    let out_s = parse_abs_path(out_raw)?;
    let src = Path::new(&src_s);
    if !src.is_file() {
        return Err(CoreError::usage(format!("ledger not found: {src_s}")));
    }
    if norm_key(&src_s) == norm_key(&out_s) {
        return Err(CoreError::usage("--out must not equal input ledger path"));
    }
    let raw = std::fs::read_to_string(src)
        .map_err(|e| CoreError::usage(format!("cannot read ledger {src_s}: {e}")))?;
    let mut rows: Vec<Value> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|e| CoreError::safety(format!("invalid ledger JSON at line {}: {e}", idx + 1)))?;
        if !value.is_object() {
            return Err(CoreError::safety(format!(
                "invalid ledger JSON at line {}: not an object",
                idx + 1
            )));
        }
        rows.push(value);
    }
    let value_to_string = |v: Option<&Value>| -> String {
        match v {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        }
    };
    let mut csv = String::new();
    csv.push('\u{feff}');
    csv.push_str(&LEDGER_FIELDS.join(","));
    csv.push_str("\r\n");
    for row in &rows {
        let obj = row.as_object().unwrap();
        let fields: Vec<String> = LEDGER_FIELDS
            .iter()
            .map(|k| {
                let val = value_to_string(obj.get(*k));
                csv_escape(&val, *k == "path" || *k == "message")
            })
            .collect();
        csv.push_str(&fields.join(","));
        csv.push_str("\r\n");
    }
    let out = Path::new(&out_s);
    write_bytes_atomic(out, csv.as_bytes())?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ds-ledger-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn catalog_escape_and_csv_injection() {
        assert_eq!(csv_escape("a,b", false), "\"a,b\"");
        assert_eq!(csv_escape("a\"b", false), "\"a\"\"b\"");
        assert_eq!(csv_escape("=cmd|calc", true), "'=cmd|calc");
        assert_eq!(csv_escape("+danger", true), "'+danger");
        assert_eq!(csv_escape("-1", true), "'-1");
        assert_eq!(csv_escape("@x", true), "'@x");
    }

    #[test]
    fn append_and_export_with_bom_crlf_and_empty_lines() {
        let dir = tmp("roundtrip");
        let ledger = dir.join("ledger.jsonl");
        let out = dir.join("ledger.csv");
        let ev = json!({"timestamp_utc":"t","batch_id":"b","plan_hash":"p","approval_hash":"","candidate_id":"c","path":"=cmd|calc","size_bytes":123,"risk":"safe","action":"recycle","status":"dry_run","message":"+danger"});
        append_ledger(&ledger, &ev).unwrap();
        append_ledger(&ledger, &ev).unwrap();
        let rows = export_ledger(ledger.to_str().unwrap(), out.to_str().unwrap()).unwrap();
        assert_eq!(rows, 2);
        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\r\n"));
        assert!(text.contains("'=cmd|calc"));
        assert!(text.contains("'+danger"));
        assert!(text.contains("123"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_missing_bad_json_and_same_path() {
        let dir = tmp("errors");
        let bad = dir.join("bad.jsonl");
        std::fs::write(&bad, "{not json\n").unwrap();
        let out = dir.join("out.csv");
        assert_eq!(export_ledger(bad.to_str().unwrap(), out.to_str().unwrap()).unwrap_err().code(), 1);
        assert_eq!(export_ledger(dir.join("missing.jsonl").to_str().unwrap(), out.to_str().unwrap()).unwrap_err().code(), 2);
        let same = dir.join("same.jsonl");
        std::fs::write(&same, "{\"path\":\"x\"}\n").unwrap();
        assert_eq!(export_ledger(same.to_str().unwrap(), same.to_str().unwrap()).unwrap_err().code(), 2);
        // empty lines skipped
        let blanks = dir.join("blanks.jsonl");
        std::fs::write(&blanks, "\n{\"path\":\"x\"}\n\n").unwrap();
        let ok_out = dir.join("ok.csv");
        assert_eq!(export_ledger(blanks.to_str().unwrap(), ok_out.to_str().unwrap()).unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}