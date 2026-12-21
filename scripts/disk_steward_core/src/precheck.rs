//! `precheck` command and reusable item/batch safety verification.

use crate::clock::{check_plan_ttl, iso_from_seconds};
use crate::error::{CoreError, CoreResult};
use crate::fs::{filetime_to_unix_ns, FsProbe};
use crate::model::{PlanCandidate, PlanDocument, PrecheckItem, PrecheckResult};
use crate::path::parse_abs_path;
use crate::policy::ProtectionPolicy;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MAX_VERIFY_ENTRIES: usize = 200_000;

pub fn parse_ids(raw: Option<&str>) -> CoreResult<Vec<String>> {
    let raw = raw.ok_or_else(|| CoreError::usage("--ids is required"))?;
    let ids: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Err(CoreError::usage("--ids is empty"));
    }
    let mut seen = HashSet::new();
    for id in &ids {
        if !seen.insert(id) {
            return Err(CoreError::usage("--ids contains duplicates"));
        }
    }
    Ok(ids)
}

fn check_path_ancestors(path: &str, fs: &dyn FsProbe) -> Result<crate::fs::EntryMeta, String> {
    let p = parse_abs_path(path).map_err(|e| e.to_string())?;
    let drive = &p[..2];
    let rest = &p[2..];
    let parts: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    let root = format!("{drive}\\");
    let root_meta = fs
        .metadata(Path::new(&root))
        .map_err(|e| format!("cannot lstat {root}: {e}"))?;
    if root_meta.is_reparse {
        return Err(format!("reparse point in ancestor: {root}"));
    }
    let mut cur = root;
    for (idx, part) in parts.iter().enumerate() {
        cur = format!("{}\\{}", cur.trim_end_matches('\\'), part);
        let meta = fs.metadata(Path::new(&cur)).map_err(|e| {
            if e.message.to_lowercase().contains("not found") || e.message.to_lowercase().contains("cannot find") {
                format!("path missing: {cur}")
            } else {
                format!("cannot lstat {cur}: {e}")
            }
        })?;
        if meta.is_reparse {
            return Err(format!("reparse point in path/ancestor: {cur}"));
        }
        if idx + 1 < parts.len() && !meta.is_dir {
            return Err(format!("ancestor is not a directory: {cur}"));
        }
        if idx + 1 == parts.len() {
            return Ok(meta);
        }
    }
    Err(format!("path missing: {p}"))
}

fn check_dir_no_reparse(dir_path: &str, fs: &dyn FsProbe, limit: usize) -> Result<(), String> {
    let mut count = 0usize;
    let mut stack: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from(dir_path)];
    while let Some(cur) = stack.pop() {
        let mut entries = fs
            .read_dir(&cur)
            .map_err(|e| format!("cannot scan candidate directory {}: {e}", cur.display()))?;
        entries.sort();
        for entry_path in entries {
            count += 1;
            if count > limit {
                return Err(format!("directory verification exceeded limit: {dir_path}"));
            }
            let meta = fs
                .metadata(&entry_path)
                .map_err(|e| format!("cannot lstat {}: {e}", entry_path.display()))?;
            if meta.is_reparse {
                return Err(format!(
                    "reparse point inside candidate: {}",
                    entry_path.display()
                ));
            }
            if meta.is_dir {
                stack.push(entry_path);
            }
        }
    }
    Ok(())
}

/// Return the list of safety errors for a single candidate (empty == pass).
pub fn item_precheck(
    cand: &PlanCandidate,
    fs: &dyn FsProbe,
    policy: &dyn ProtectionPolicy,
) -> Vec<String> {
    let mut errs = Vec::new();
    let p = match parse_abs_path(&cand.path) {
        Ok(p) => p,
        Err(e) => return vec![format!("invalid path: {e}")],
    };
    if let Err(e) = policy.check(&p) {
        errs.push(e.to_string());
    }
    let meta = match check_path_ancestors(&p, fs) {
        Ok(m) => m,
        Err(e) => {
            errs.push(e);
            return errs;
        }
    };
    if !meta.is_dir {
        errs.push("candidate is not a directory".to_string());
        return errs;
    }
    let expected = (
        cand.dev as i128,
        cand.ino as i128,
        cand.native_size as i128,
        cand.mtime_ns as i128,
    );
    let actual = (
        meta.dev as i128,
        meta.ino as i128,
        meta.size as i128,
        filetime_to_unix_ns(meta.last_write_time) as i128,
    );
    if expected != actual {
        errs.push(format!(
            "identity changed: expected=({}, {}, {}, {}) actual=({}, {}, {}, {})",
            expected.0, expected.1, expected.2, expected.3, actual.0, actual.1, actual.2, actual.3
        ));
    }
    if cand.has_reparse_inside {
        errs.push("candidate marked contains_reparse".to_string());
    }
    if let Err(e) = check_dir_no_reparse(&p, fs, MAX_VERIFY_ENTRIES) {
        errs.push(e);
    }
    errs
}

pub fn run_precheck(
    plan: &PlanDocument,
    _plan_hash: &str,
    ids: &[String],
    fs: &dyn FsProbe,
    policy: &dyn ProtectionPolicy,
    now: i64,
) -> (bool, Vec<PrecheckItem>, Vec<String>) {
    let mut errors = Vec::new();
    let mut items = Vec::new();
    if let Err(e) = check_plan_ttl(&plan.created_at, now) {
        errors.push(e);
    }
    let by_id: HashMap<&str, &PlanCandidate> = plan
        .candidates
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    for cid in ids {
        match by_id.get(cid.as_str()) {
            None => {
                errors.push(format!("id not found in plan candidates: {cid}"));
                items.push(PrecheckItem {
                    id: cid.clone(),
                    ok: false,
                    errors: vec!["id not found".to_string()],
                    path: None,
                });
            }
            Some(cand) => {
                let errs = item_precheck(cand, fs, policy);
                let ok = errs.is_empty();
                if !ok {
                    for e in &errs {
                        errors.push(format!("{cid}: {e}"));
                    }
                }
                items.push(PrecheckItem {
                    id: cid.clone(),
                    ok,
                    errors: errs,
                    path: Some(cand.path.clone()),
                });
            }
        }
    }
    let ok = errors.is_empty();
    (ok, items, errors)
}

pub fn build_precheck_result(
    plan_hash: &str,
    ids: &[String],
    ok: bool,
    items: Vec<PrecheckItem>,
    errors: Vec<String>,
    now: i64,
) -> PrecheckResult {
    PrecheckResult {
        checked_at: iso_from_seconds(now),
        plan_hash: plan_hash.to_string(),
        ids: ids.to_vec(),
        ok,
        errors,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{EntryMeta, FsError};
    use crate::model::PlanCandidate;
    use crate::policy::ConfigPolicy;
    use std::collections::HashMap;
    use std::path::PathBuf;

    struct MockFs {
        entries: HashMap<String, EntryMeta>,
        children: HashMap<String, Vec<PathBuf>>,
        reparse_inside: HashMap<String, bool>,
    }

    impl FsProbe for MockFs {
        fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError> {
            self.entries
                .get(&path.to_string_lossy().to_lowercase())
                .cloned()
                .ok_or_else(|| FsError::new("not found"))
        }
        fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, FsError> {
            if self.reparse_inside.get(&path.to_string_lossy().to_lowercase()) == Some(&true) {
                Ok(vec![PathBuf::from(format!("{}\\inner_link", path.display()))])
            } else {
                Ok(self
                    .children
                    .get(&path.to_string_lossy().to_lowercase())
                    .cloned()
                    .unwrap_or_default())
            }
        }
    }

    fn meta(dir: bool, dev: u64, ino: u64, size: u64, ft: u64) -> EntryMeta {
        EntryMeta {
            is_dir: dir,
            is_file: !dir,
            is_reparse: false,
            size,
            last_write_time: ft,
            dev,
            ino,
            link_count: 1,
            identity_error: None,
        }
    }

    fn cand(path: &str) -> PlanCandidate {
        PlanCandidate {
            id: "cand_test".to_string(),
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

    fn base_fs(root_path: &str) -> MockFs {
        let mut entries = HashMap::new();
        entries.insert(
            r"d:\".to_string(),
            meta(true, 1, 1, 0, 116_444_736_000_000_000),
        );
        // Populate every ancestor directory (e.g. D:\scan for D:\scan\__pycache__).
        let key = root_path.to_lowercase();
        let suffix = key.strip_prefix("d:\\").unwrap_or(&key);
        let mut cur = "d:".to_string();
        for part in suffix.split('\\').filter(|s| !s.is_empty()) {
            cur = format!("{cur}\\{part}");
            entries
                .entry(cur.clone())
                .or_insert_with(|| meta(true, 1, 2, 0, 116_444_736_000_000_000));
        }
        entries.insert(
            key.clone(),
            meta(true, 7, 42, 10, 116_444_736_000_000_000),
        );
        let mut children = HashMap::new();
        children.insert(key, Vec::new());
        MockFs {
            entries,
            children,
            reparse_inside: HashMap::new(),
        }
    }

    #[test]
    fn valid_item_passes() {
        let p = r"D:\scan\__pycache__";
        let fs = base_fs(p);
        let policy = ConfigPolicy::from_lists(&[r"D:\Protected"], &[], &[]);
        assert!(item_precheck(&cand(p), &fs, &policy).is_empty());
    }

    #[test]
    fn identity_change_and_protected_path_fail() {
        let p = r"D:\scan\__pycache__";
        let fs = base_fs(p);
        let policy = ConfigPolicy::from_lists(&[r"D:\Protected"], &[], &[]);
        let mut c = cand(p);
        c.ino = 99;
        let errs = item_precheck(&c, &fs, &policy);
        assert!(errs.iter().any(|e| e.contains("identity changed")), "{errs:?}");
        let protected = cand(r"D:\Protected\__pycache__");
        let mut pfs = base_fs(r"D:\Protected\__pycache__");
        pfs.entries.insert(
            r"d:\protected".to_string(),
            meta(true, 1, 2, 0, 116_444_736_000_000_000),
        );
        let errs2 = item_precheck(&protected, &pfs, &policy);
        assert!(errs2.iter().any(|e| e.contains("protected")), "{errs2:?}");
    }

    #[test]
    fn ancestor_reparse_and_inner_reparse_fail() {
        let p = r"D:\link\__pycache__";
        let mut fs = base_fs(p);
        let mut link = meta(true, 1, 2, 0, 116_444_736_000_000_000);
        link.is_reparse = true;
        fs.entries.insert(r"d:\link".to_string(), link);
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let errs = item_precheck(&cand(p), &fs, &policy);
        assert!(errs.iter().any(|e| e.to_lowercase().contains("reparse")), "{errs:?}");

        let p2 = r"D:\scan\__pycache__";
        let mut fs2 = base_fs(p2);
        fs2.reparse_inside.insert(p2.to_lowercase(), true);
        // inner link metadata is also marked reparse
        let mut inner = meta(false, 2, 3, 1, 116_444_736_000_000_000);
        inner.is_reparse = true;
        fs2.entries.insert(format!("{}\\inner_link", p2).to_lowercase(), inner);
        let errs2 = item_precheck(&cand(p2), &fs2, &policy);
        assert!(errs2.iter().any(|e| e.contains("reparse point inside")), "{errs2:?}");
    }

    #[test]
    fn target_reparse_and_directory_limit_fail() {
        let p = r"D:\scan\__pycache__";
        let mut fs = base_fs(p);
        fs.entries.get_mut(&p.to_lowercase()).unwrap().is_reparse = true;
        let policy = ConfigPolicy::from_lists(&[], &[], &[]);
        let errs = item_precheck(&cand(p), &fs, &policy);
        assert!(errs.iter().any(|e| e.to_lowercase().contains("reparse")), "{errs:?}");

        let mut fs2 = base_fs(p);
        let a = format!("{p}\\a");
        let b = format!("{p}\\b");
        fs2.entries.insert(
            a.to_lowercase(),
            meta(false, 7, 43, 1, 116_444_736_000_000_000),
        );
        fs2.entries.insert(
            b.to_lowercase(),
            meta(false, 7, 44, 1, 116_444_736_000_000_000),
        );
        fs2.children.insert(
            p.to_lowercase(),
            vec![std::path::PathBuf::from(&a), std::path::PathBuf::from(&b)],
        );
        let err = check_dir_no_reparse(p, &fs2, 1).unwrap_err();
        assert!(err.contains("exceeded limit"), "{err}");
    }

    #[test]
    fn parse_ids_rejects_empty_duplicate() {
        assert!(parse_ids(None).unwrap_err().code() == 2);
        assert!(parse_ids(Some("a,a")).unwrap_err().code() == 2);
        assert_eq!(parse_ids(Some(" a, b ")).unwrap(), vec!["a", "b"]);
    }
}