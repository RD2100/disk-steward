//! `plan` command: build a reviewable plan document from an inventory.

use crate::clock::iso_from_seconds;
use crate::config::RulesConfig;
use crate::error::{CoreError, CoreResult};
use crate::inventory::load_inventory;
use crate::model::{PlanDocument, RiskCounts};
use crate::output::{sha256_hex, write_json_file};
use crate::path::parse_abs_path;
use crate::policy::ProtectionPolicy;
use crate::rules::{build_plan, RuleSet};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct LoadedPlan {
    pub path: PathBuf,
    pub raw: Vec<u8>,
    pub hash: String,
    pub doc: PlanDocument,
}

pub fn create_plan(
    inventory_raw: &str,
    cfg: &RulesConfig,
    policy: &dyn ProtectionPolicy,
    rules: &RuleSet,
    now: i64,
) -> CoreResult<(PlanDocument, RiskCounts)> {
    let inv = load_inventory(inventory_raw)?;
    let set = build_plan(&inv.records, &inv.root, policy, rules);
    let doc = PlanDocument {
        schema_version: "1".to_string(),
        rule_version: cfg.rule_version.clone(),
        created_at: iso_from_seconds(now),
        source_inventory_sha256: inv.sha256,
        candidates: set.candidates,
        locked_items: set.locked_items,
    };
    Ok((doc, set.counts))
}

pub fn write_plan(out_dir_raw: &str, doc: &PlanDocument) -> CoreResult<PathBuf> {
    let out_dir = parse_abs_path(out_dir_raw)?;
    let dir = Path::new(&out_dir);
    if dir.exists() && !dir.is_dir() {
        return Err(CoreError::usage(format!(
            "--out exists and is not a directory: {out_dir}"
        )));
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| CoreError::usage(format!("cannot create output directory: {e}")))?;
    let path = dir.join("plan.json");
    write_json_file(&path, doc)?;
    Ok(path)
}

pub fn load_plan(path_raw: &str) -> CoreResult<LoadedPlan> {
    let p = parse_abs_path(path_raw)?;
    let path = PathBuf::from(&p);
    if !path.is_file() {
        return Err(CoreError::usage(format!("plan not found: {p}")));
    }
    let raw = std::fs::read(&path)
        .map_err(|e| CoreError::usage(format!("cannot read plan {p}: {e}")))?;
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|e| CoreError::safety(format!("invalid plan JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::safety("invalid plan JSON: not an object"))?;
    if !obj.get("candidates").map(|v| v.is_array()).unwrap_or(false) {
        return Err(CoreError::safety("plan candidates missing"));
    }
    let doc: PlanDocument = serde_json::from_value(value)
        .map_err(|e| CoreError::safety(format!("invalid plan JSON: {e}")))?;
    let hash = sha256_hex(&raw);
    Ok(LoadedPlan {
        path,
        raw,
        hash,
        doc,
    })
}