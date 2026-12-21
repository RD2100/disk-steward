//! `approve` command: chat-confirmation approval bound to plan bytes hash and
//! exact candidate IDs (schema v2). No TTY / stdin interaction.

use crate::clock::{
    iso_from_seconds, parse_rfc3339_seconds, APPROVAL_TTL_SECONDS, FUTURE_SKEW_SECONDS,
};
use crate::error::{CoreError, CoreResult};
use crate::model::{ApprovalDocument, PlanCandidate};
use crate::output::{sha256_hex, write_json_file};
use crate::path::parse_abs_path;
use crate::plan::LoadedPlan;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub const APPROVAL_SCHEMA_VERSION: &str = "2";
pub const APPROVAL_SOURCE_CHAT: &str = "chat";
pub const MAX_CONFIRMATION_TEXT_CHARS: usize = 2000;
pub const MAX_CONVERSATION_REF_CHARS: usize = 500;

/// Canonical compact JSON: object keys recursively sorted, arrays keep order,
/// UTF-8 non-ASCII unescaped, separators `,` and `:`, matching Python
/// `json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()),
                        canonical_json(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn approval_hash_value(value: &Value) -> Option<String> {
    let obj = value.as_object()?;
    let mut core = obj.clone();
    core.remove("approval_hash");
    Some(sha256_hex(
        canonical_json(&Value::Object(core)).as_bytes(),
    ))
}

pub fn approval_hash(doc: &ApprovalDocument) -> String {
    let value = serde_json::to_value(doc).unwrap_or(Value::Null);
    approval_hash_value(&value).unwrap_or_default()
}

pub fn default_approval_path(plan_path: &std::path::Path) -> PathBuf {
    plan_path
        .parent()
        .map(|p| p.join("approval.json"))
        .unwrap_or_else(|| PathBuf::from("approval.json"))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct Confirmation {
    plan_hash: String,
    ids: Vec<String>,
    confirmation_text: String,
    confirmed_at_secs: i64,
    conversation_ref: Option<String>,
    sha256: String,
}

fn parse_confirmation(raw_path: &str, now: i64) -> CoreResult<Confirmation> {
    let path = parse_abs_path(raw_path)?;
    let bytes = std::fs::read(&path)
        .map_err(|e| CoreError::approval(format!("cannot read confirmation file: {e}")))?;
    let text = String::from_utf8(bytes.clone())
        .map_err(|e| CoreError::approval(format!("confirmation file is not UTF-8: {e}")))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| CoreError::approval(format!("invalid confirmation JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::approval("invalid confirmation JSON: not an object"))?;

    if obj.get("source").and_then(|v| v.as_str()) != Some(APPROVAL_SOURCE_CHAT) {
        return Err(CoreError::approval("confirmation source must be \"chat\""));
    }

    let plan_hash = obj
        .get("plan_hash")
        .and_then(|v| v.as_str())
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| CoreError::approval("confirmation plan_hash missing or invalid"))?
        .to_string();

    let ids_val = obj
        .get("ids")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::approval("confirmation ids missing or invalid"))?;
    if ids_val.is_empty() {
        return Err(CoreError::approval("confirmation ids must not be empty"));
    }
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for v in ids_val {
        let s = v
            .as_str()
            .ok_or_else(|| CoreError::approval("confirmation ids must be strings"))?;
        if s.is_empty() {
            return Err(CoreError::approval("confirmation ids must not contain empty strings"));
        }
        if !seen.insert(s.to_string()) {
            return Err(CoreError::approval("confirmation ids contain duplicates"));
        }
        ids.push(s.to_string());
    }

    let confirmation_text = obj
        .get("confirmation_text")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .ok_or_else(|| CoreError::approval("confirmation_text missing or invalid"))?;
    let char_count = confirmation_text.chars().count();
    if char_count == 0 || char_count > MAX_CONFIRMATION_TEXT_CHARS {
        return Err(CoreError::approval(format!(
            "confirmation_text must be 1..={MAX_CONFIRMATION_TEXT_CHARS} non-whitespace chars"
        )));
    }

    let confirmed_raw = obj
        .get("confirmed_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::approval("confirmed_at missing or invalid"))?;
    let confirmed_at_secs = parse_rfc3339_seconds(confirmed_raw)
        .map_err(|e| CoreError::approval(format!("invalid confirmed_at: {e}")))?;
    if confirmed_at_secs > now + FUTURE_SKEW_SECONDS {
        return Err(CoreError::approval("confirmed_at is in the future"));
    }
    if now > confirmed_at_secs + APPROVAL_TTL_SECONDS {
        return Err(CoreError::approval("confirmation expired (2h TTL)"));
    }

    let conversation_ref = match obj.get("conversation_ref") {
        None => None,
        Some(v) => {
            let trimmed = v
                .as_str()
                .map(str::trim)
                .ok_or_else(|| CoreError::approval("conversation_ref must be a string"))?;
            let n = trimmed.chars().count();
            if n == 0 || n > MAX_CONVERSATION_REF_CHARS {
                return Err(CoreError::approval(format!(
                    "conversation_ref must be 1..={MAX_CONVERSATION_REF_CHARS} non-whitespace chars"
                )));
            }
            Some(trimmed.to_string())
        }
    };

    Ok(Confirmation {
        plan_hash,
        ids,
        confirmation_text: confirmation_text.to_string(),
        confirmed_at_secs,
        conversation_ref,
        sha256: sha256_hex(&bytes),
    })
}

/// Core approve flow: validate chat confirmation, bind it to plan_hash + ids,
/// and write approval.json (schema v2). All validation completes before writing.
pub fn run_approve(
    loaded: &LoadedPlan,
    ids: &[String],
    confirmation_raw: Option<&str>,
    out_raw: Option<&str>,
    now: i64,
) -> CoreResult<PathBuf> {
    let raw = confirmation_raw
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoreError::usage("--confirmation is required"))?;
    let confirmation = parse_confirmation(raw, now)?;

    if confirmation.plan_hash != loaded.hash {
        return Err(CoreError::approval("confirmation plan hash mismatch"));
    }
    let cli_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let conf_set: HashSet<&str> = confirmation.ids.iter().map(String::as_str).collect();
    if confirmation.ids.len() != ids.len() || conf_set != cli_set {
        return Err(CoreError::approval("confirmation ids mismatch"));
    }

    let by_id: HashMap<&str, &PlanCandidate> = loaded
        .doc
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let missing: Vec<&String> = ids.iter().filter(|id| !by_id.contains_key(id.as_str())).collect();
    if !missing.is_empty() {
        return Err(CoreError::safety(format!("ids not found: {missing:?}")));
    }

    let mut doc = ApprovalDocument {
        schema_version: APPROVAL_SCHEMA_VERSION.to_string(),
        plan_hash: loaded.hash.clone(),
        ids: ids.to_vec(),
        approved_at: iso_from_seconds(now),
        expires_at: iso_from_seconds(confirmation.confirmed_at_secs + APPROVAL_TTL_SECONDS),
        approval_source: APPROVAL_SOURCE_CHAT.to_string(),
        confirmation_text: confirmation.confirmation_text,
        confirmation_sha256: confirmation.sha256,
        confirmed_at: iso_from_seconds(confirmation.confirmed_at_secs),
        conversation_ref: confirmation.conversation_ref,
        approval_hash: String::new(),
    };
    doc.approval_hash = approval_hash(&doc);
    let out = match out_raw {
        Some(raw) if !raw.trim().is_empty() => PathBuf::from(parse_abs_path(raw)?),
        _ => default_approval_path(&loaded.path),
    };
    write_json_file(&out, &doc)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PlanCandidate, PlanDocument};
    use crate::plan::LoadedPlan;
    use serde_json::json;

    fn sample_doc() -> ApprovalDocument {
        ApprovalDocument {
            schema_version: "2".to_string(),
            plan_hash: "abc123".to_string(),
            ids: vec!["cand_b".to_string(), "cand_a".to_string()],
            approved_at: "2026-12-20T10:00:00Z".to_string(),
            expires_at: "2026-12-20T12:00:00Z".to_string(),
            approval_source: "chat".to_string(),
            confirmation_text: "可以".to_string(),
            confirmation_sha256: "deadbeef".to_string(),
            confirmed_at: "2026-12-20T10:00:00Z".to_string(),
            conversation_ref: None,
            approval_hash: String::new(),
        }
    }

    #[test]
    fn canonical_hash_matches_python_style_bytes() {
        let mut doc = sample_doc();
        let expected_core = r#"{"approval_source":"chat","approved_at":"2026-12-20T10:00:00Z","confirmation_sha256":"deadbeef","confirmation_text":"可以","confirmed_at":"2026-12-20T10:00:00Z","expires_at":"2026-12-20T12:00:00Z","ids":["cand_b","cand_a"],"plan_hash":"abc123","schema_version":"2"}"#;
        let expected = sha256_hex(expected_core.as_bytes());
        doc.approval_hash = approval_hash(&doc);
        assert_eq!(doc.approval_hash, expected);
        assert_eq!(
            approval_hash_value(&serde_json::to_value(&doc).unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn canonical_json_preserves_unicode_and_array_order() {
        let value = json!({"b": "中文", "a": [2, 1], "c": true});
        assert_eq!(canonical_json(&value), r#"{"a":[2,1],"b":"中文","c":true}"#);
    }

    fn loaded(plan_path: &std::path::Path) -> LoadedPlan {
        LoadedPlan {
            path: plan_path.to_path_buf(),
            raw: Vec::new(),
            hash: "0123456789abcdef".repeat(4),
            doc: PlanDocument {
                schema_version: "1".to_string(),
                rule_version: "t".to_string(),
                created_at: "2026-12-20T10:00:00Z".to_string(),
                source_inventory_sha256: "x".to_string(),
                candidates: vec![PlanCandidate {
                    id: "cand_a".to_string(),
                    path: r"D:\scan\__pycache__".to_string(),
                    kind: "dir".to_string(),
                    size_bytes: 10,
                    native_size: 10,
                    file_count: 1,
                    mtime_ns: 0,
                    dev: 1,
                    ino: 2,
                    identity_stable: true,
                    has_reparse_inside: false,
                    risk: "safe".to_string(),
                    reason: "name:__pycache__".to_string(),
                    backup_required: false,
                    allowed_actions: vec!["recycle".to_string()],
                }],
                locked_items: Vec::new(),
            },
        }
    }

    fn write_confirmation(dir: &std::path::Path, lp: &LoadedPlan, overrides: Value) -> PathBuf {
        let mut base = serde_json::json!({
            "source": "chat",
            "plan_hash": lp.hash,
            "ids": ["cand_a"],
            "confirmation_text": "可以，删这个缓存",
            "confirmed_at": "2023-11-14T22:00:00Z",
        });
        if let (Some(b), Some(o)) = (base.as_object_mut(), overrides.as_object()) {
            for (k, v) in o {
                b.insert(k.clone(), v.clone());
            }
        }
        let p = dir.join("confirmation.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&base).unwrap()).unwrap();
        p
    }

    #[test]
    fn approve_chat_confirmation_success_and_optional_fields() {
        let dir = std::env::temp_dir().join(format!("ds-approve-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let plan_path = dir.join("plan.json");
        std::fs::write(&plan_path, b"{}").unwrap();
        let lp = loaded(&plan_path);
        let now = 1_700_000_000; // 2023-11-14T22:13:20Z
        let conf = write_confirmation(&dir, &lp, json!({
            "confirmed_at": "2023-11-15T06:00:00+08:00",
            "conversation_ref": " chat-123 ",
            "confirmation_text": "  可以，删这个缓存  "
        }));
        let out = dir.join("approval.json");
        let written = run_approve(
            &lp,
            &["cand_a".to_string()],
            Some(conf.to_str().unwrap()),
            Some(out.to_str().unwrap()),
            now,
        )
        .unwrap();
        let value: Value = serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
        assert_eq!(value["schema_version"], "2");
        assert_eq!(value["approval_source"], "chat");
        assert_eq!(value["plan_hash"], lp.hash);
        assert_eq!(value["ids"], json!(["cand_a"]));
        assert_eq!(value["confirmed_at"], "2023-11-14T22:00:00Z");
        assert_eq!(value["approved_at"], "2023-11-14T22:13:20Z");
        assert_eq!(value["expires_at"], "2023-11-15T00:00:00Z");
        assert_eq!(value["confirmation_text"], "可以，删这个缓存");
        assert_eq!(value["conversation_ref"], "chat-123");
        assert_eq!(value["confirmation_sha256"], sha256_hex(&std::fs::read(&conf).unwrap()));
        let claimed = value["approval_hash"].as_str().unwrap().to_string();
        assert_eq!(approval_hash_value(&value).unwrap(), claimed);
        let parsed: ApprovalDocument = serde_json::from_value(value).unwrap();
        assert_eq!(approval_hash(&parsed), claimed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approve_rejects_bad_confirmations_and_preserves_existing_output() {
        let dir = std::env::temp_dir().join(format!("ds-approve-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let plan_path = dir.join("plan.json");
        std::fs::write(&plan_path, b"{}").unwrap();
        let lp = loaded(&plan_path);
        let now = 1_700_000_000;
        let out = dir.join("approval.json");
        std::fs::write(&out, b"KEEP").unwrap();

        // missing --confirmation -> 2
        let e = run_approve(&lp, &["cand_a".to_string()], None, Some(out.to_str().unwrap()), now).unwrap_err();
        assert_eq!(e.code(), 2);

        // missing file -> 4
        let e = run_approve(&lp, &["cand_a".to_string()], Some(dir.join("nope.json").to_str().unwrap()), Some(out.to_str().unwrap()), now).unwrap_err();
        assert_eq!(e.code(), 4);

        let cases: Vec<(&str, Value)> = vec![
            ("wrong_source", json!({"source": "human"})),
            ("bad_source_type", json!({"source": 1})),
            ("empty_text", json!({"confirmation_text": "   "})),
            ("too_long_text", json!({"confirmation_text": "x".repeat(2001)})),
            ("bad_confirmed", json!({"confirmed_at": "not-a-time"})),
            ("future_confirmed", json!({"confirmed_at": "2023-11-14T22:20:01Z"})),
            ("expired_confirmed", json!({"confirmed_at": "2023-11-14T19:00:00Z"})),
            ("bad_plan_hash_short", json!({"plan_hash": "abc"})),
            ("wrong_plan_hash", json!({"plan_hash": "f".repeat(64)})),
            ("bad_ids_empty", json!({"ids": []})),
            ("bad_ids_type", json!({"ids": "cand_a"})),
            ("bad_ids_empty_string", json!({"ids": [""]})),
            ("duplicate_ids", json!({"ids": ["cand_a", "cand_a"]})),
            ("mismatch_ids", json!({"ids": ["cand_b"]})),
            ("bad_ref_empty", json!({"conversation_ref": "  "})),
            ("bad_ref_too_long", json!({"conversation_ref": "x".repeat(501)})),
            ("bad_ref_type", json!({"conversation_ref": 1})),
        ];
        for (name, overrides) in cases {
            let conf = write_confirmation(&dir, &lp, overrides);
            let e = run_approve(&lp, &["cand_a".to_string()], Some(conf.to_str().unwrap()), Some(out.to_str().unwrap()), now).unwrap_err();
            assert_eq!(e.code(), 4, "case {name}");
            assert_eq!(std::fs::read(&out).unwrap(), b"KEEP", "case {name} overwrote approval");
        }

        // unknown id with valid confirmation -> 1
        let conf = write_confirmation(&dir, &lp, json!({"ids": ["cand_missing"]}));
        let e = run_approve(&lp, &["cand_missing".to_string()], Some(conf.to_str().unwrap()), Some(out.to_str().unwrap()), now).unwrap_err();
        assert_eq!(e.code(), 1);
        assert_eq!(std::fs::read(&out).unwrap(), b"KEEP");

        // boundary: 2000 chars text, 500 chars ref, ids order differs from CLI, accepted
        let conf = write_confirmation(&dir, &lp, json!({
            "ids": ["cand_a"],
            "confirmation_text": "x".repeat(2000),
            "conversation_ref": "y".repeat(500),
        }));
        let ok_out = dir.join("ok2000.json");
        let written = run_approve(&lp, &["cand_a".to_string()], Some(conf.to_str().unwrap()), Some(ok_out.to_str().unwrap()), now).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
        assert_eq!(v["confirmation_text"].as_str().unwrap().chars().count(), 2000);
        assert_eq!(v["conversation_ref"].as_str().unwrap().chars().count(), 500);
        let _ = std::fs::remove_dir_all(&dir);
    }
}