//! `apply` command (dry-run and approved recycle execution), built around
//! injectable `FsProbe` and `Recycler` traits so it is testable without
//! touching real user files.

use crate::approve::approval_hash_value;
use crate::approve::{APPROVAL_SCHEMA_VERSION, APPROVAL_SOURCE_CHAT, MAX_CONVERSATION_REF_CHARS};
use crate::clock::{
    iso_from_seconds, parse_rfc3339_seconds, APPROVAL_TTL_SECONDS, FUTURE_SKEW_SECONDS,
};
use crate::error::{CoreError, CoreResult};
use crate::fs::FsProbe;
use crate::ledger::append_ledger;
use crate::model::PlanCandidate;
use crate::output::sha256_hex;
use crate::path::parse_abs_path;
use crate::plan::LoadedPlan;
use crate::policy::ProtectionPolicy;
use crate::precheck::{item_precheck, run_precheck};
use crate::recycle::Recycler;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub recycled: u64,
    pub failed: u64,
    pub ledger: PathBuf,
}

fn new_batch_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    let raw = format!("{nanos}:{}:{c}", std::process::id());
    sha256_hex(raw.as_bytes())[..12].to_string()
}

pub fn default_ledger_path(plan_path: &Path) -> PathBuf {
    plan_path
        .parent()
        .map(|p| p.join("ledger.jsonl"))
        .unwrap_or_else(|| PathBuf::from("ledger.jsonl"))
}

pub fn truncate_message(s: &str) -> String {
    if s.chars().count() > 500 {
        s.chars().take(500).collect()
    } else {
        s.to_string()
    }
}

fn ledger_event(
    now: i64,
    batch_id: &str,
    plan_hash: &str,
    approval_hash: &str,
    cand: &PlanCandidate,
    status: &str,
    message: &str,
) -> Value {
    json!({
        "timestamp_utc": iso_from_seconds(now),
        "batch_id": batch_id,
        "plan_hash": plan_hash,
        "approval_hash": approval_hash,
        "candidate_id": &cand.id,
        "path": &cand.path,
        "size_bytes": cand.size_bytes,
        "risk": &cand.risk,
        "action": "recycle",
        "status": status,
        "message": truncate_message(message),
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate an approval document; all failures are Approval errors (exit 4).
pub fn validate_approval(
    approval_raw: Option<&str>,
    plan_hash: &str,
    ids: &[String],
    now: i64,
) -> CoreResult<String> {
    let Some(raw) = approval_raw.filter(|s| !s.trim().is_empty()) else {
        return Err(CoreError::approval("--execute requires --approval"));
    };
    let p = parse_abs_path(raw)?;
    let path = Path::new(&p);
    if !path.is_file() {
        return Err(CoreError::approval("approval file not found"));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| CoreError::approval(format!("cannot read approval file: {e}")))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| CoreError::approval(format!("invalid approval JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::approval("invalid approval JSON: not an object"))?;
    if obj.get("schema_version").and_then(|v| v.as_str()) != Some(APPROVAL_SCHEMA_VERSION) {
        return Err(CoreError::approval("unsupported approval schema_version"));
    }
    if obj.contains_key("interactive") || obj.contains_key("confirmation_phrase_hash") {
        return Err(CoreError::approval("legacy approval fields are not allowed"));
    }
    if obj.get("plan_hash").and_then(|v| v.as_str()) != Some(plan_hash) {
        return Err(CoreError::approval("plan hash mismatch"));
    }
    let approval_ids_val = obj
        .get("ids")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::approval("approval ids missing or invalid"))?;
    let mut approval_ids = Vec::new();
    let mut seen = HashSet::new();
    for v in approval_ids_val {
        let s = v
            .as_str()
            .ok_or_else(|| CoreError::approval("approval ids must be strings"))?;
        if !seen.insert(s.to_string()) {
            return Err(CoreError::approval("approval ids contain duplicates"));
        }
        approval_ids.push(s.to_string());
    }
    let cli_set: HashSet<String> = ids.iter().cloned().collect();
    let app_set: HashSet<String> = approval_ids.iter().cloned().collect();
    if approval_ids.len() != ids.len() || app_set != cli_set {
        return Err(CoreError::approval("approval ids mismatch"));
    }
    if obj.get("approval_source").and_then(|v| v.as_str()) != Some(APPROVAL_SOURCE_CHAT) {
        return Err(CoreError::approval("approval_source must be \"chat\""));
    }
    let confirmation_text = obj
        .get("confirmation_text")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::approval("confirmation_text missing or empty"))?;
    if confirmation_text.chars().count() > 2000 {
        return Err(CoreError::approval("confirmation_text is too long"));
    }
    let confirmation_sha = obj
        .get("confirmation_sha256")
        .and_then(|v| v.as_str())
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| CoreError::approval("confirmation_sha256 missing or invalid"))?;
    let _ = confirmation_sha;
    if let Some(v) = obj.get("conversation_ref") {
        let trimmed = v
            .as_str()
            .map(str::trim)
            .ok_or_else(|| CoreError::approval("conversation_ref must be a string"))?;
        let n = trimmed.chars().count();
        if n == 0 || n > MAX_CONVERSATION_REF_CHARS {
            return Err(CoreError::approval("conversation_ref invalid"));
        }
    }
    let confirmed_raw = obj
        .get("confirmed_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::approval("invalid confirmed_at"))?;
    let confirmed = parse_rfc3339_seconds(confirmed_raw)
        .map_err(|e| CoreError::approval(format!("invalid confirmed_at: {e}")))?;
    if confirmed > now + FUTURE_SKEW_SECONDS {
        return Err(CoreError::approval("confirmed_at is in the future"));
    }
    if now > confirmed + APPROVAL_TTL_SECONDS {
        return Err(CoreError::approval("confirmation expired (2h TTL)"));
    }
    let approved_raw = obj
        .get("approved_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::approval("invalid approved_at"))?;
    let approved = parse_rfc3339_seconds(approved_raw)
        .map_err(|e| CoreError::approval(format!("invalid approved_at: {e}")))?;
    if approved > now + FUTURE_SKEW_SECONDS {
        return Err(CoreError::approval("approved_at is in the future"));
    }
    if approved < confirmed - FUTURE_SKEW_SECONDS {
        return Err(CoreError::approval("approved_at is too early vs confirmed_at"));
    }
    let expires_raw = obj
        .get("expires_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::approval("invalid approval expiry"))?;
    let expires = parse_rfc3339_seconds(expires_raw)
        .map_err(|e| CoreError::approval(format!("invalid approval expiry: {e}")))?;
    let expected_expires = confirmed + APPROVAL_TTL_SECONDS;
    if expires != expected_expires {
        return Err(CoreError::approval("approval expiry not confirmed_at + 2h"));
    }
    if now > expires {
        return Err(CoreError::approval("approval expired"));
    }
    let claimed = obj
        .get("approval_hash")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::approval("approval hash invalid"))?;
    let computed = approval_hash_value(&value)
        .ok_or_else(|| CoreError::approval("approval hash invalid"))?;
    if claimed != computed {
        return Err(CoreError::approval("approval hash invalid"));
    }
    Ok(claimed.to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn run_apply(
    loaded: &LoadedPlan,
    ids: &[String],
    approval_raw: Option<&str>,
    execute: bool,
    ledger_raw: Option<&str>,
    now: i64,
    fs: &dyn FsProbe,
    policy: &dyn ProtectionPolicy,
    recycler: &dyn Recycler,
) -> CoreResult<ApplyReport> {
    let mut by_id: HashMap<&str, &PlanCandidate> = HashMap::new();
    for c in &loaded.doc.candidates {
        by_id.insert(c.id.as_str(), c);
    }
    let missing: Vec<&String> = ids.iter().filter(|id| !by_id.contains_key(id.as_str())).collect();
    if !missing.is_empty() {
        return Err(CoreError::safety(format!("ids not found: {missing:?}")));
    }
    let ledger = match ledger_raw {
        Some(raw) if !raw.trim().is_empty() => PathBuf::from(parse_abs_path(raw)?),
        _ => default_ledger_path(&loaded.path),
    };
    let batch_id = new_batch_id();
    let approval_hash = if execute {
        validate_approval(approval_raw, &loaded.hash, ids, now)?
    } else {
        String::new()
    };
    let (ok, _items, errors) = run_precheck(&loaded.doc, &loaded.hash, ids, fs, policy, now);
    if !ok {
        if execute {
            for cid in ids {
                let cand = by_id[cid.as_str()];
                let ev = ledger_event(
                    now,
                    &batch_id,
                    &loaded.hash,
                    &approval_hash,
                    cand,
                    "precheck_failed",
                    &errors.join("; "),
                );
                append_ledger(&ledger, &ev)?;
            }
        }
        return Err(CoreError::safety(errors.join("; ")));
    }
    if !execute {
        for cid in ids {
            let cand = by_id[cid.as_str()];
            let ev = ledger_event(
                now,
                &batch_id,
                &loaded.hash,
                "",
                cand,
                "dry_run",
                "dry-run; no changes",
            );
            append_ledger(&ledger, &ev)?;
        }
        return Ok(ApplyReport {
            dry_run: true,
            recycled: 0,
            failed: 0,
            ledger,
        });
    }

    let mut recycled = 0u64;
    let mut failed = 0u64;
    for cid in ids {
        let cand = by_id[cid.as_str()];
        let errs = item_precheck(cand, fs, policy);
        if !errs.is_empty() {
            failed += 1;
            let ev = ledger_event(
                now,
                &batch_id,
                &loaded.hash,
                &approval_hash,
                cand,
                "skipped",
                &errs.join("; "),
            );
            append_ledger(&ledger, &ev)?;
            continue;
        }
        let planned = ledger_event(
            now,
            &batch_id,
            &loaded.hash,
            &approval_hash,
            cand,
            "planned",
            "intent",
        );
        append_ledger(&ledger, &planned)?;
        match recycler.recycle(&cand.path) {
            Ok(msg) => {
                recycled += 1;
                let ev = ledger_event(
                    now,
                    &batch_id,
                    &loaded.hash,
                    &approval_hash,
                    cand,
                    "recycled",
                    &msg,
                );
                append_ledger(&ledger, &ev)?;
            }
            Err(msg) => {
                failed += 1;
                let ev = ledger_event(
                    now,
                    &batch_id,
                    &loaded.hash,
                    &approval_hash,
                    cand,
                    "failed",
                    &msg,
                );
                append_ledger(&ledger, &ev)?;
            }
        }
    }
    Ok(ApplyReport {
        dry_run: false,
        recycled,
        failed,
        ledger,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approve::approval_hash;
    use crate::fs::{EntryMeta, FsError};
    use crate::model::{ApprovalDocument, PlanCandidate, PlanDocument};
    use crate::path::norm_key;
    use crate::policy::ConfigPolicy;
    use crate::plan::LoadedPlan;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::path::Path;

    struct MockFs {
        entries: HashMap<String, EntryMeta>,
        children: HashMap<String, Vec<PathBuf>>,
    }
    impl FsProbe for MockFs {
        fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError> {
            self.entries
                .get(&norm_key(&path.to_string_lossy()))
                .cloned()
                .ok_or_else(|| FsError::new("not found"))
        }
        fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, FsError> {
            Ok(self
                .children
                .get(&norm_key(&path.to_string_lossy()))
                .cloned()
                .unwrap_or_default())
        }
    }
    fn meta(dir: bool) -> EntryMeta {
        EntryMeta {
            is_dir: dir,
            is_file: !dir,
            is_reparse: false,
            size: 10,
            last_write_time: 116_444_736_000_000_000,
            dev: 7,
            ino: 42,
            link_count: 1,
            identity_error: None,
        }
    }
    fn fixture_fs(root: &str) -> MockFs {
        let mut entries = HashMap::new();
        let mut children = HashMap::new();
        entries.insert(r"d:\".to_string(), meta(true));
        // ancestors for D:\scan\__pycache__
        entries.insert(r"d:\scan".to_string(), meta(true));
        entries.insert(norm_key(root), meta(true));
        children.insert(norm_key(root), Vec::new());
        MockFs { entries, children }
    }
    struct MockRecycler {
        fail: bool,
        calls: RefCell<Vec<String>>,
    }
    impl Recycler for MockRecycler {
        fn recycle(&self, path: &str) -> Result<String, String> {
            self.calls.borrow_mut().push(path.to_string());
            if self.fail {
                Err("mock recycle failed".to_string())
            } else {
                Ok("recycled".to_string())
            }
        }
    }
    fn candidate(path: &str) -> PlanCandidate {
        PlanCandidate {
            id: "cand_a".to_string(),
            path: path.to_string(),
            kind: "dir".to_string(),
            size_bytes: 10,
            native_size: 10,
            file_count: 1,
            mtime_ns: 0,
            dev: 7,
            ino: 42,
            identity_stable: true,
            has_reparse_inside: false,
            risk: "safe".to_string(),
            reason: "name:__pycache__".to_string(),
            backup_required: false,
            allowed_actions: vec!["recycle".to_string()],
        }
    }
    fn write_plan(dir: &Path, created: i64) -> LoadedPlan {
        std::fs::create_dir_all(dir).unwrap();
        let plan_path = dir.join("plan.json");
        let doc = PlanDocument {
            schema_version: "1".to_string(),
            rule_version: "2026-12-20.rust-2".to_string(),
            created_at: iso_from_seconds(created),
            source_inventory_sha256: "x".to_string(),
            candidates: vec![candidate(r"D:\scan\__pycache__")],
            locked_items: Vec::new(),
        };
        let bytes = crate::output::pretty_json(&doc).unwrap();
        std::fs::write(&plan_path, &bytes).unwrap();
        LoadedPlan {
            path: plan_path,
            hash: sha256_hex(&bytes),
            raw: bytes,
            doc,
        }
    }
    fn approval_for(plan: &LoadedPlan, dir: &Path, now: i64, confirmed_offset: i64) -> String {
        let confirmed = now + confirmed_offset;
        let mut doc = ApprovalDocument {
            schema_version: "2".to_string(),
            plan_hash: plan.hash.clone(),
            ids: vec!["cand_a".to_string()],
            approved_at: iso_from_seconds(now),
            expires_at: iso_from_seconds(confirmed + APPROVAL_TTL_SECONDS),
            approval_source: "chat".to_string(),
            confirmation_text: "可以，删这个缓存".to_string(),
            confirmation_sha256: sha256_hex(b"confirmation"),
            confirmed_at: iso_from_seconds(confirmed),
            conversation_ref: None,
            approval_hash: String::new(),
        };
        doc.approval_hash = approval_hash(&doc);
        let p = dir.join("approval.json");
        std::fs::write(&p, crate::output::pretty_json(&doc).unwrap()).unwrap();
        p.to_string_lossy().to_string()
    }
    fn rehash(value: &mut Value) {
        let h = approval_hash_value(value).unwrap();
        value["approval_hash"] = json!(h);
    }
    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ds-apply-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn dry_run_default_and_explicit_do_not_call_recycler() {
        let dir = tmp("dry");
        let plan = write_plan(&dir, 1_700_000_000);
        let fs = fixture_fs(r"D:\scan\__pycache__");
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let rec = MockRecycler { fail: false, calls: RefCell::new(Vec::new()) };
        let ledger = dir.join("ledger.jsonl");
        let report = run_apply(
            &plan, &["cand_a".to_string()], Some("ignored.json"), false,
            Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec,
        ).unwrap();
        assert!(report.dry_run && report.recycled == 0 && report.failed == 0);
        assert!(rec.calls.borrow().is_empty());
        let line = std::fs::read_to_string(&ledger).unwrap();
        let v: Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
        assert_eq!(v["status"], "dry_run");
        assert_eq!(v["approval_hash"], "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_approval_failures_exit_4_and_never_recycle() {
        let dir = tmp("approval");
        let plan = write_plan(&dir, 1_700_000_000);
        let fs = fixture_fs(r"D:\scan\__pycache__");
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let rec = MockRecycler { fail: false, calls: RefCell::new(Vec::new()) };
        let ledger = dir.join("ledger.jsonl");
        // missing
        let e = run_apply(&plan, &["cand_a".to_string()], None, true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap_err();
        assert_eq!(e.code(), 4);
        // expired confirmation / approval
        let exp = approval_for(&plan, &dir, 1_700_000_000, -7300);
        let e = run_apply(&plan, &["cand_a".to_string()], Some(&exp), true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap_err();
        assert_eq!(e.code(), 4);
        // wrong plan hash
        let good = approval_for(&plan, &dir, 1_700_000_000, 0);
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&good).unwrap()).unwrap();
        v["plan_hash"] = json!("deadbeef");
        let bad_plan = dir.join("bad_plan.json");
        std::fs::write(&bad_plan, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        let e = run_apply(&plan, &["cand_a".to_string()], Some(bad_plan.to_str().unwrap()), true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap_err();
        assert_eq!(e.code(), 4);
        // non-object approval
        let nonobj = dir.join("nonobj.json");
        std::fs::write(&nonobj, "[]").unwrap();
        let e = run_apply(&plan, &["cand_a".to_string()], Some(nonobj.to_str().unwrap()), true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap_err();
        assert_eq!(e.code(), 4);
        // tampered hash, ids mismatch, duplicate ids, invalid expiry, legacy/non-chat fields
        let base_good = approval_for(&plan, &dir, 1_700_000_000, 0);
        let base_val: Value = serde_json::from_str(&std::fs::read_to_string(&base_good).unwrap()).unwrap();
        let variants: Vec<(&str, Value)> = vec![
            ("tamper_hash", {
                let mut v = base_val.clone();
                v["approval_hash"] = json!("0".repeat(64));
                v
            }),
            ("ids_mismatch", {
                let mut v = base_val.clone();
                v["ids"] = json!(["cand_other"]);
                v
            }),
            ("ids_duplicate", {
                let mut v = base_val.clone();
                v["ids"] = json!(["cand_a", "cand_a"]);
                v
            }),
            ("bad_expiry", {
                let mut v = base_val.clone();
                v["expires_at"] = json!("not-a-time");
                v
            }),
            ("legacy_v1", {
                let mut v = base_val.clone();
                v["schema_version"] = json!("1");
                v["interactive"] = json!(true);
                v["confirmation_phrase_hash"] = json!(sha256_hex(b"x"));
                rehash(&mut v);
                v
            }),
            ("legacy_interactive_field", {
                let mut v = base_val.clone();
                v["interactive"] = json!(true);
                rehash(&mut v);
                v
            }),
            ("legacy_phrase_field", {
                let mut v = base_val.clone();
                v["confirmation_phrase_hash"] = json!(sha256_hex(b"x"));
                rehash(&mut v);
                v
            }),
            ("wrong_source", {
                let mut v = base_val.clone();
                v["approval_source"] = json!("human");
                rehash(&mut v);
                v
            }),
            ("empty_text", {
                let mut v = base_val.clone();
                v["confirmation_text"] = json!("   ");
                rehash(&mut v);
                v
            }),
            ("bad_confirmation_sha", {
                let mut v = base_val.clone();
                v["confirmation_sha256"] = json!("XYZ");
                rehash(&mut v);
                v
            }),
            ("bad_confirmed_at", {
                let mut v = base_val.clone();
                v["confirmed_at"] = json!("not-a-time");
                rehash(&mut v);
                v
            }),
            ("future_confirmed_at", {
                let mut v = base_val.clone();
                v["confirmed_at"] = json!(iso_from_seconds(1_700_000_000 + 301));
                v["expires_at"] = json!(iso_from_seconds(1_700_000_000 + 301 + APPROVAL_TTL_SECONDS));
                rehash(&mut v);
                v
            }),
            ("future_approved_at", {
                let mut v = base_val.clone();
                v["approved_at"] = json!(iso_from_seconds(1_700_000_000 + 301));
                rehash(&mut v);
                v
            }),
            ("approved_too_early", {
                let mut v = base_val.clone();
                v["confirmed_at"] = json!(iso_from_seconds(1_700_000_000));
                v["approved_at"] = json!(iso_from_seconds(1_700_000_000 - 301));
                rehash(&mut v);
                v
            }),
            ("expiry_mismatch", {
                let mut v = base_val.clone();
                v["expires_at"] = json!(iso_from_seconds(1_700_000_000 + APPROVAL_TTL_SECONDS + 1));
                rehash(&mut v);
                v
            }),
            ("bad_conversation_ref", {
                let mut v = base_val.clone();
                v["conversation_ref"] = json!("x".repeat(501));
                rehash(&mut v);
                v
            }),
        ];
        for (name, v) in variants {
            let p = dir.join(format!("{name}.json"));
            std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
            let e = run_apply(&plan, &["cand_a".to_string()], Some(p.to_str().unwrap()), true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap_err();
            assert_eq!(e.code(), 4, "variant {name}");
        }
        assert!(rec.calls.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_success_and_recycler_failure_ledger() {
        let dir = tmp("exec");
        let plan = write_plan(&dir, 1_700_000_000);
        let fs = fixture_fs(r"D:\scan\__pycache__");
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let approval = approval_for(&plan, &dir, 1_700_000_000, 0);
        let rec = MockRecycler { fail: false, calls: RefCell::new(Vec::new()) };
        let ledger = dir.join("ok.jsonl");
        let rep = run_apply(&plan, &["cand_a".to_string()], Some(&approval), true, Some(ledger.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec).unwrap();
        assert_eq!((rep.recycled, rep.failed), (1, 0));
        assert_eq!(rec.calls.borrow().len(), 1);
        let statuses: Vec<String> = std::fs::read_to_string(&ledger).unwrap().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["status"].as_str().unwrap().to_string()).collect();
        assert_eq!(statuses, vec!["planned", "recycled"]);

        let rec_fail = MockRecycler { fail: true, calls: RefCell::new(Vec::new()) };
        let ledger2 = dir.join("fail.jsonl");
        let rep2 = run_apply(&plan, &["cand_a".to_string()], Some(&approval), true, Some(ledger2.to_str().unwrap()), 1_700_000_000, &fs, &policy, &rec_fail).unwrap();
        assert_eq!((rep2.recycled, rep2.failed), (0, 1));
        let statuses2: Vec<String> = std::fs::read_to_string(&ledger2).unwrap().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["status"].as_str().unwrap().to_string()).collect();
        assert_eq!(statuses2, vec!["planned", "failed"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_plan_blocks_before_recycler() {
        let dir = tmp("expired_plan");
        let now = 1_700_000_000;
        let plan = write_plan(&dir, now - 25 * 3600);
        let fs = fixture_fs(r"D:\scan\__pycache__");
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let approval = approval_for(&plan, &dir, now, 0);
        let rec = MockRecycler { fail: false, calls: RefCell::new(Vec::new()) };
        let ledger = dir.join("ledger.jsonl");
        let e = run_apply(&plan, &["cand_a".to_string()], Some(&approval), true, Some(ledger.to_str().unwrap()), now, &fs, &policy, &rec).unwrap_err();
        assert_eq!(e.code(), 1);
        assert!(rec.calls.borrow().is_empty());
        let statuses: Vec<String> = std::fs::read_to_string(&ledger).unwrap().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["status"].as_str().unwrap().to_string()).collect();
        assert_eq!(statuses, vec!["precheck_failed"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}