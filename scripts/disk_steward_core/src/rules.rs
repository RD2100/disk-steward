//! Candidate and locked-item classification shared by `scan` summary counts
//! and the `plan` command. Single source of truth for rule application, IDs,
//! topmost-wins ordering and locked descendants.

use crate::config::RulesConfig;
use crate::model::{LockedItem, PlanCandidate, Record, RiskCounts};
use crate::output::sha256_hex;
use crate::path::{basename, depth, is_within, norm_key};
use crate::policy::ProtectionPolicy;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct RuleSet {
    safe: HashSet<String>,
    review: HashSet<String>,
}

impl RuleSet {
    pub fn from_config(cfg: &RulesConfig) -> Self {
        let mut safe = HashSet::new();
        let mut review = HashSet::new();
        for r in &cfg.candidate_rules {
            let key = r.name.to_lowercase();
            if r.risk == "safe" {
                safe.insert(key);
            } else {
                review.insert(key);
            }
        }
        Self { safe, review }
    }

    pub fn risk_for(&self, name: &str) -> Option<&'static str> {
        let key = name.to_lowercase();
        if self.safe.contains(&key) {
            Some("safe")
        } else if self.review.contains(&key) {
            Some("review")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct Classification {
    pub counts: RiskCounts,
    pub candidates_count: u64,
    pub locked_count: u64,
}

#[derive(Debug, Clone)]
pub struct PlanSet {
    pub candidates: Vec<PlanCandidate>,
    pub locked_items: Vec<LockedItem>,
    pub counts: RiskCounts,
}

impl PlanSet {
    pub fn classification(&self) -> Classification {
        Classification {
            counts: self.counts.clone(),
            candidates_count: self.candidates.len() as u64,
            locked_count: self.locked_items.len() as u64,
        }
    }
}

pub fn candidate_id(rec: &Record) -> String {
    let raw = format!(
        "{}\0{}\0{}\0{}\0{}",
        norm_key(&rec.path),
        rec.dev,
        rec.ino,
        rec.size_bytes,
        rec.mtime_ns
    );
    format!("cand_{}", &sha256_hex(raw.as_bytes())[..16])
}

pub fn locked_id(path: &str) -> String {
    format!("lock_{}", &sha256_hex(norm_key(path).as_bytes())[..16])
}

/// Build the complete plan candidate/locked lists using the exact rule
/// semantics of stage 1 and the Rust scan summary.
pub fn build_plan(
    records: &[Record],
    root: &str,
    policy: &dyn ProtectionPolicy,
    rules: &RuleSet,
) -> PlanSet {
    let root_key = norm_key(root);
    let git_keys: Vec<String> = records
        .iter()
        .filter(|r| basename(&r.path).eq_ignore_ascii_case(".git"))
        .map(|r| norm_key(&r.path))
        .collect();

    let mut candidates: Vec<PlanCandidate> = Vec::new();
    let mut locked: Vec<LockedItem> = Vec::new();

    for rec in records.iter().filter(|r| r.kind == "dir") {
        let key = norm_key(&rec.path);
        if key == root_key {
            continue;
        }
        let name = basename(&rec.path).to_lowercase();
        let Some(base_risk) = rules.risk_for(&name) else {
            continue;
        };
        if key.split('\\').any(|part| part == ".git") {
            continue;
        }
        if policy.check(&rec.path).is_err() {
            continue;
        }
        let contains_git = git_keys.iter().any(|gk| is_within(gk, &key));
        if rec.contains_reparse || contains_git {
            let mut reasons = Vec::new();
            if rec.contains_reparse {
                reasons.push("contains_reparse");
            }
            if contains_git {
                reasons.push("contains_git_project");
            }
            locked.push(LockedItem {
                id: locked_id(&rec.path),
                path: rec.path.clone(),
                kind: "dir".to_string(),
                size_bytes: rec.size_bytes,
                native_size: rec.native_size,
                file_count: rec.file_count,
                mtime_ns: rec.mtime_ns,
                dev: rec.dev,
                ino: rec.ino,
                risk: "locked".to_string(),
                reason: reasons.join(","),
                allowed_actions: Vec::new(),
            });
            continue;
        }
        let identity_stable = rec.ino != 0;
        let risk = if identity_stable { base_risk } else { "review" };
        let mut reason = format!("name:{}", basename(&rec.path));
        if !identity_stable {
            reason.push_str(";identity_unstable");
        }
        candidates.push(PlanCandidate {
            id: candidate_id(rec),
            path: rec.path.clone(),
            kind: "dir".to_string(),
            size_bytes: rec.size_bytes,
            native_size: rec.native_size,
            file_count: rec.file_count,
            mtime_ns: rec.mtime_ns,
            dev: rec.dev,
            ino: rec.ino,
            identity_stable,
            has_reparse_inside: rec.contains_reparse,
            risk: risk.to_string(),
            reason,
            backup_required: risk == "review",
            allowed_actions: vec!["recycle".to_string()],
        });
    }

    let locked_keys: Vec<String> = locked.iter().map(|x| norm_key(&x.path)).collect();
    candidates.sort_by(|a, b| {
        depth(&norm_key(&a.path))
            .cmp(&depth(&norm_key(&b.path)))
            .then_with(|| norm_key(&a.path).cmp(&norm_key(&b.path)))
    });
    let mut kept: Vec<PlanCandidate> = Vec::new();
    let mut kept_keys: Vec<String> = Vec::new();
    for cand in candidates {
        let ck = norm_key(&cand.path);
        if locked_keys.iter().any(|lk| is_within(&ck, lk)) {
            continue;
        }
        if kept_keys.iter().any(|kk| is_within(&ck, kk)) {
            continue;
        }
        kept.push(cand);
        kept_keys.push(ck);
    }

    let mut counts = RiskCounts::default();
    for c in &kept {
        if c.risk == "safe" {
            counts.safe += 1;
        } else {
            counts.review += 1;
        }
        if c.backup_required {
            counts.backup_required += 1;
        }
    }
    counts.locked = locked.len() as u64;
    PlanSet {
        candidates: kept,
        locked_items: locked,
        counts,
    }
}

/// Summary-level counts derived from the shared `build_plan` pipeline.
pub fn classify_counts(
    records: &[Record],
    root: &str,
    policy: &dyn ProtectionPolicy,
    rules: &RuleSet,
) -> Classification {
    build_plan(records, root, policy, rules).classification()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ConfigPolicy;

    fn rec(path: &str, kind: &str, ino: u64, contains_reparse: bool) -> Record {
        Record {
            path: path.to_string(),
            kind: kind.to_string(),
            size_bytes: 10,
            native_size: 0,
            physical_size_bytes: 10,
            file_count: if kind == "file" { 1 } else { 0 },
            mtime_ns: 1,
            dev: 1,
            ino,
            link_count: 1,
            contains_reparse,
            error: None,
            identity_error: None,
        }
    }

    fn rules() -> RuleSet {
        let cfg = crate::config::parse_config_str(
            r#"{"schema_version":"1","rule_version":"t","scan":{"default_backend":"walker","default_max_entries":10,"default_max_seconds":1,"hard_max_entries":10,"hard_max_seconds":10},"protected":{"subtree":["D:\\Protected"],"exact":[],"forbidden_components":[]},"candidate_rules":[{"name":"__pycache__","risk":"safe"},{"name":"node_modules","risk":"review"},{"name":"build","risk":"review"}]}"#,
            std::path::Path::new(r"C:\Skill"),
            "test",
        )
        .unwrap();
        RuleSet::from_config(&cfg)
    }

    #[test]
    fn topmost_wins_and_counts_match_rules() {
        let records = vec![
            rec(r"D:\scan", "dir", 1, false),
            rec(r"D:\scan\node_modules", "dir", 2, false),
            rec(r"D:\scan\node_modules\sub\__pycache__", "dir", 3, false),
            rec(r"D:\scan\pkg\__pycache__", "dir", 4, false),
        ];
        let policy = ConfigPolicy::from_lists(&[r"D:\Protected"], &[], &[]);
        let out = build_plan(&records, r"D:\scan", &policy, &rules());
        assert_eq!(out.candidates.len(), 2);
        assert_eq!(out.counts.safe, 1);
        assert_eq!(out.counts.review, 1);
        assert_eq!(out.counts.locked, 0);
    }

    #[test]
    fn reparse_and_git_project_are_locked_and_drop_children() {
        let records = vec![
            rec(r"D:\scan", "dir", 1, false),
            rec(r"D:\scan\node_modules", "dir", 2, true),
            rec(r"D:\scan\node_modules\__pycache__", "dir", 3, false),
            rec(r"D:\scan\proj\build", "dir", 5, false),
            rec(r"D:\scan\proj\build\.git", "dir", 6, false),
        ];
        let policy = ConfigPolicy::from_lists(&[r"D:\Protected"], &[], &[]);
        let out = build_plan(&records, r"D:\scan", &policy, &rules());
        assert_eq!(out.counts.locked, 2);
        assert_eq!(out.candidates.len(), 0);
        assert!(out.locked_items.iter().any(|x| x.reason == "contains_git_project"));
    }

    #[test]
    fn candidate_id_matches_independent_formula() {
        let rec = rec(r"D:\scan\cache\__pycache__", "dir", 42, false);
        let expected_raw = "d:\\scan\\cache\\__pycache__\0" ; // assembled below with explicit NULs
        let raw = format!("{}\0{}\0{}\0{}\0{}", norm_key(&rec.path), rec.dev, rec.ino, rec.size_bytes, rec.mtime_ns);
        assert!(raw.starts_with(expected_raw));
        assert_eq!(candidate_id(&rec), format!("cand_{}", &sha256_hex(raw.as_bytes())[..16]));
        assert_eq!(locked_id(r"C:\A\B"), format!("lock_{}", &sha256_hex(b"c:\\a\\b")[..16]));
    }
}