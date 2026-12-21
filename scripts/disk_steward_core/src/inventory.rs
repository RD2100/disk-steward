//! Read and validate an inventory produced by `scan` (or the Python prototype).

use crate::error::{CoreError, CoreResult};
use crate::model::Record;
use crate::output::sha256_hex;
use crate::path::parse_abs_path;
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct LoadedInventory {
    pub root: String,
    pub records: Vec<Record>,
    pub sha256: String,
}

pub fn load_inventory(path_raw: &str) -> CoreResult<LoadedInventory> {
    let p = parse_abs_path(path_raw)?;
    let path = Path::new(&p);
    if !path.is_file() {
        return Err(CoreError::usage(format!("inventory not found: {p}")));
    }
    let raw = std::fs::read(path)
        .map_err(|e| CoreError::usage(format!("cannot read inventory {p}: {e}")))?;
    let sha256 = sha256_hex(&raw);
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|e| CoreError::safety(format!("invalid inventory JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::safety("invalid inventory JSON: not an object"))?;
    if obj.get("truncated").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(CoreError::safety("inventory is truncated; refusing to plan"));
    }
    let root_raw = obj
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::safety("inventory records missing"))?;
    let root = parse_abs_path(root_raw)?;
    let recs = obj
        .get("records")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::safety("inventory records missing"))?;
    let mut records = Vec::with_capacity(recs.len());
    for rec in recs {
        let parsed: Record = serde_json::from_value(rec.clone())
            .map_err(|e| CoreError::safety(format!("invalid inventory record: {e}")))?;
        records.push(parsed);
    }
    Ok(LoadedInventory {
        root,
        records,
        sha256,
    })
}