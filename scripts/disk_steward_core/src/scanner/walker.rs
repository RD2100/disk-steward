//! Portable read-only directory walker implementing `ScanBackend`.
//!
//! Responsibilities are deliberately limited to traversal, size aggregation,
//! hardlink deduplication, and record creation. Filesystem access goes through
//! `FsProbe`; policy and rules are passed in as traits/config data.

use super::{ScanBackend, ScanRequest};
use crate::error::{CoreError, CoreResult};
use crate::fs::{filetime_to_unix_ns, FsProbe};
use crate::model::{
    EngineInfo, HardlinkStats, Inventory, Record, ScanOutcome, ENGINE_NAME, ENGINE_VERSION,
    SCHEMA_VERSION,
};
use crate::path::{norm_key, parse_abs_path};
use crate::policy::ProtectionPolicy;
use crate::rules::{classify_counts, RuleSet};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

pub struct WalkerBackend<F: FsProbe> {
    fs: F,
}

impl<F: FsProbe> WalkerBackend<F> {
    pub fn new(fs: F) -> Self {
        Self { fs }
    }
}

struct WalkState<'a> {
    request: &'a ScanRequest,
    out_key: String,
    start: Instant,
    entries: u64,
    errors: u64,
    truncated: bool,
    abort_reason: Option<String>,
    seen_links: HashMap<(u64, u64), Vec<usize>>,
    duplicate_files: u64,
    saved_bytes: u64,
    records: Vec<Record>,
}

impl<'a> WalkState<'a> {
    fn time_exceeded(&self) -> bool {
        self.start.elapsed().as_secs_f64() > self.request.options.max_seconds
    }
}

#[derive(Default)]
struct Accum {
    logical: u64,
    physical: u64,
    files: u64,
    contains_reparse: bool,
}

impl<F: FsProbe> WalkerBackend<F> {
    fn walk_dir(&self, dir_path: &str, state: &mut WalkState<'_>) -> Accum {
        let mut acc = Accum::default();
        let mut entries = match self.fs.read_dir_entries(Path::new(dir_path)) {
            Ok(v) => v,
            Err(err) => {
                state.errors += 1;
                state.records.push(Record::error_record(dir_path, err.message));
                return acc;
            }
        };
        entries.sort_by(|a, b| norm_key(&a.path).cmp(&norm_key(&b.path)));

        for entry in entries {
            if state.truncated {
                break;
            }
            if norm_key(&entry.path) == state.out_key {
                continue;
            }
            if state.entries >= state.request.options.max_entries {
                state.truncated = true;
                state.abort_reason = Some("max_entries".to_string());
                break;
            }
            if state.time_exceeded() {
                state.truncated = true;
                state.abort_reason = Some("max_seconds".to_string());
                break;
            }
            state.entries += 1;
            let child = entry.path;

            if let Some(err_msg) = entry.error {
                state.errors += 1;
                state.records.push(Record::error_record(&child, err_msg));
                continue;
            }
            if entry.is_reparse {
                acc.contains_reparse = true;
                continue;
            }

            if entry.is_dir {
                // Directory entries in the parent NTFS index can carry a stale
                // mtime compared with the directory's own metadata. Refresh via
                // metadata (one handle per directory, not per entry) so records
                // stay byte-compatible with Python os.lstat.
                let meta = match self.fs.metadata(Path::new(&child)) {
                    Ok(m) => m,
                    Err(err) => {
                        state.errors += 1;
                        state.records.push(Record::error_record(&child, err.message));
                        continue;
                    }
                };
                if meta.is_reparse {
                    acc.contains_reparse = true;
                    continue;
                }
                if meta.identity_error.is_some() {
                    state.errors += 1;
                }
                let mtime_ns = filetime_to_unix_ns(meta.last_write_time);
                let child_acc = self.walk_dir(&child, state);
                state.records.push(Record {
                    path: child.clone(),
                    kind: "dir".to_string(),
                    size_bytes: child_acc.logical,
                    native_size: meta.size,
                    physical_size_bytes: child_acc.physical,
                    file_count: child_acc.files,
                    mtime_ns,
                    dev: meta.dev,
                    ino: meta.ino,
                    link_count: meta.link_count,
                    contains_reparse: child_acc.contains_reparse,
                    error: None,
                    identity_error: meta.identity_error,
                });
                acc.logical = acc.logical.saturating_add(child_acc.logical);
                acc.physical = acc.physical.saturating_add(child_acc.physical);
                acc.files = acc.files.saturating_add(child_acc.files);
                acc.contains_reparse |= child_acc.contains_reparse;
                if state.truncated {
                    break;
                }
            } else if entry.is_file {
                if entry.identity_error.is_some() {
                    state.errors += 1;
                }
                let mtime_ns = filetime_to_unix_ns(entry.last_write_time);
                let mut physical = entry.size;
                let record_idx = state.records.len();
                let mut link_count = entry.link_count;
                if entry.ino != 0 {
                    let key = (entry.dev, entry.ino);
                    let previous = state.seen_links.get(&key).cloned().unwrap_or_default();
                    if !previous.is_empty() {
                        physical = 0;
                        state.duplicate_files += 1;
                        state.saved_bytes = state.saved_bytes.saturating_add(entry.size);
                        // Directory enumeration does not provide hard-link counts;
                        // backfill exact counts lazily only when a duplicate pair
                        // is actually observed. A metadata failure must never fail
                        // the scan or alter identities already captured.
                        if let Ok(cur_meta) = self.fs.metadata(Path::new(&child)) {
                            link_count = cur_meta.link_count;
                            for idx in &previous {
                                state.records[*idx].link_count = cur_meta.link_count;
                            }
                        }
                    }
                    state
                        .seen_links
                        .entry(key)
                        .or_insert_with(Vec::new)
                        .push(record_idx);
                }
                state.records.push(Record {
                    path: child.clone(),
                    kind: "file".to_string(),
                    size_bytes: entry.size,
                    native_size: entry.size,
                    physical_size_bytes: physical,
                    file_count: 1,
                    mtime_ns,
                    dev: entry.dev,
                    ino: entry.ino,
                    link_count,
                    contains_reparse: false,
                    error: None,
                    identity_error: entry.identity_error,
                });
                acc.logical = acc.logical.saturating_add(entry.size);
                acc.physical = acc.physical.saturating_add(physical);
                acc.files = acc.files.saturating_add(1);
            }
        }
        acc
    }
}

impl<F: FsProbe> ScanBackend for WalkerBackend<F> {
    fn name(&self) -> &'static str {
        "walker"
    }

    fn scan(
        &self,
        request: &ScanRequest,
        policy: &dyn ProtectionPolicy,
        rules: &RuleSet,
    ) -> CoreResult<ScanOutcome> {
        let root = parse_abs_path(&request.root)?;
        let out_dir = parse_abs_path(&request.out_dir)?;
        let root_meta = self
            .fs
            .metadata(Path::new(&root))
            .map_err(|e| CoreError::io(format!("cannot inspect scan root: {e}")))?;
        if root_meta.is_reparse {
            return Err(CoreError::safety("scan root is a reparse point"));
        }
        if !root_meta.is_dir {
            return Err(CoreError::usage("scan root is not a directory"));
        }

        let mut state = WalkState {
            request,
            out_key: norm_key(&out_dir),
            start: Instant::now(),
            entries: 0,
            errors: 0,
            truncated: false,
            abort_reason: None,
            seen_links: HashMap::new(),
            duplicate_files: 0,
            saved_bytes: 0,
            records: Vec::new(),
        };
        let root_acc = self.walk_dir(&root, &mut state);
        let root_mtime = filetime_to_unix_ns(root_meta.last_write_time);
        if root_meta.identity_error.is_some() {
            state.errors += 1;
        }
        state.records.push(Record {
            path: root.clone(),
            kind: "dir".to_string(),
            size_bytes: root_acc.logical,
            native_size: root_meta.size,
            physical_size_bytes: root_acc.physical,
            file_count: root_acc.files,
            mtime_ns: root_mtime,
            dev: root_meta.dev,
            ino: root_meta.ino,
            link_count: root_meta.link_count,
            contains_reparse: root_acc.contains_reparse,
            error: None,
            identity_error: root_meta.identity_error.clone(),
        });

        let classification = classify_counts(&state.records, &root, policy, rules);
        let hardlink_stats = HardlinkStats {
            duplicate_files: state.duplicate_files,
            saved_bytes: state.saved_bytes,
        };
        let engine = EngineInfo {
            name: ENGINE_NAME.to_string(),
            version: ENGINE_VERSION.to_string(),
            backend: self.name().to_string(),
        };
        let inventory = Inventory {
            schema_version: SCHEMA_VERSION.to_string(),
            rule_version: request.rule_version.clone(),
            engine,
            root,
            scanned_at: crate::output::utc_now_rfc3339(),
            truncated: state.truncated,
            abort_reason: state.abort_reason,
            entries_scanned: state.entries,
            errors_count: state.errors,
            hardlink_stats,
            records: state.records,
        };
        Ok(ScanOutcome {
            inventory,
            risk_counts: classification.counts,
            candidates_count: classification.candidates_count,
            locked_count: classification.locked_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{EntryMeta, FsError, WINDOWS_EPOCH_DIFF_100NS};
    use crate::model::ScanOptions;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    #[derive(Default)]
    struct MockFs {
        metas: HashMap<String, EntryMeta>,
        dirs: HashMap<String, Vec<PathBuf>>,
    }

    impl MockFs {
        fn add_dir(&mut self, path: &str, children: &[&str]) {
            let children: Vec<PathBuf> = children.iter().map(PathBuf::from).collect();
            self.dirs.insert(norm_key(path), children);
            self.metas.insert(
                norm_key(path),
                EntryMeta {
                    is_dir: true,
                    is_file: false,
                    is_reparse: false,
                    size: 0,
                    last_write_time: 0,
                    dev: 7,
                    ino: 1,
                    link_count: 1,
                    identity_error: None,
                },
            );
        }
        fn add_file(&mut self, path: &str, size: u64, ino: u64, reparse: bool) {
            self.metas.insert(
                norm_key(path),
                EntryMeta {
                    is_dir: false,
                    is_file: !reparse,
                    is_reparse: reparse,
                    size,
                    last_write_time: WINDOWS_EPOCH_DIFF_100NS as u64 + 10,
                    dev: 7,
                    ino,
                    link_count: if ino == 11 { 2 } else { 1 },
                    identity_error: None,
                },
            );
        }
    }

    impl FsProbe for MockFs {
        fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError> {
            self.metas
                .get(&norm_key(&path.to_string_lossy()))
                .cloned()
                .ok_or_else(|| FsError::new("missing"))
        }
        fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, FsError> {
            self.dirs
                .get(&norm_key(&path.to_string_lossy()))
                .cloned()
                .ok_or_else(|| FsError::new("read_dir failed"))
        }
    }

    fn policy() -> crate::policy::ConfigPolicy {
        crate::policy::ConfigPolicy::from_lists(&[r"D:\Protected"], &[], &[])
    }

    fn rules() -> RuleSet {
        let cfg = crate::config::parse_config_str(
            r#"{"schema_version":"1","rule_version":"r1","scan":{"default_backend":"walker","default_max_entries":100,"default_max_seconds":60,"hard_max_entries":500000,"hard_max_seconds":1800},"protected":{"subtree":["D:\\Protected"],"exact":[],"forbidden_components":[]},"candidate_rules":[{"name":"__pycache__","risk":"safe"},{"name":"node_modules","risk":"review"}]}"#,
            Path::new(r"C:\Skill"),
            "test",
        )
        .unwrap();
        RuleSet::from_config(&cfg)
    }

    fn request(max_entries: u64) -> ScanRequest {
        ScanRequest {
            root: r"D:\scan".to_string(),
            out_dir: r"D:\scan\out".to_string(),
            options: ScanOptions {
                max_entries,
                max_seconds: 60.0,
            },
            rule_version: "r1".to_string(),
        }
    }

    #[test]
    fn computes_hardlink_dedup_and_reparse_propagation() {
        let mut fs = MockFs::default();
        fs.add_dir(r"D:\scan", &[r"D:\scan\out", r"D:\scan\a.txt", r"D:\scan\b.txt", r"D:\scan\link", r"D:\scan\__pycache__", r"D:\scan\out"]);
        // Duplicate child intentionally not harmful; out dir is skipped.
        fs.add_dir(r"D:\scan\out", &[]);
        fs.add_dir(r"D:\scan\__pycache__", &[]);
        fs.add_file(r"D:\scan\a.txt", 100, 11, false);
        fs.add_file(r"D:\scan\b.txt", 100, 11, false);
        fs.add_file(r"D:\scan\link", 5, 12, true);
        let backend = WalkerBackend::new(fs);
        let outcome = backend.scan(&request(100), &policy(), &rules()).unwrap();
        let inv = &outcome.inventory;
        assert_eq!(inv.hardlink_stats.duplicate_files, 1);
        assert_eq!(inv.hardlink_stats.saved_bytes, 100);
        let root = inv.records.iter().find(|r| r.path == r"D:\scan").unwrap();
        assert_eq!(root.size_bytes, 200);
        assert_eq!(root.physical_size_bytes, 100);
        assert!(root.contains_reparse);
        assert!(!inv.records.iter().any(|r| r.path.ends_with("a.txt") && r.physical_size_bytes == 0));
        assert!(inv.records.iter().any(|r| r.path.ends_with("b.txt") && r.physical_size_bytes == 0));
        assert!(!inv.records.iter().any(|r| r.path == r"D:\scan\out"));
        assert_eq!(outcome.candidates_count, 1);
        assert_eq!(outcome.risk_counts.safe, 1);
        assert_eq!(inv.records.iter().find(|r| r.path == r"D:\scan\a.txt").unwrap().link_count, 2);
        assert_eq!(inv.records.iter().find(|r| r.path == r"D:\scan\b.txt").unwrap().link_count, 2);
    }

    struct FastDupFs {
        child_meta_ok: bool,
    }

    impl FsProbe for FastDupFs {
        fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError> {
            if path == Path::new(r"D:\scan") {
                return Ok(EntryMeta {
                    is_dir: true,
                    is_file: false,
                    is_reparse: false,
                    size: 0,
                    last_write_time: 0,
                    dev: 7,
                    ino: 1,
                    link_count: 1,
                    identity_error: None,
                });
            }
            if !self.child_meta_ok {
                return Err(FsError::new("metadata unavailable"));
            }
            Ok(EntryMeta {
                is_dir: false,
                is_file: true,
                is_reparse: false,
                size: 100,
                last_write_time: WINDOWS_EPOCH_DIFF_100NS as u64 + 10,
                dev: 7,
                ino: 11,
                link_count: 2,
                identity_error: None,
            })
        }
        fn read_dir(&self, _path: &Path) -> Result<Vec<PathBuf>, FsError> {
            Err(FsError::new("not used"))
        }
        fn read_dir_entries(
            &self,
            path: &Path,
        ) -> Result<Vec<crate::fs::DirEntryInfo>, FsError> {
            if path != Path::new(r"D:\scan") {
                return Ok(Vec::new());
            }
            let mk = |p: &str| crate::fs::DirEntryInfo {
                path: p.to_string(),
                is_dir: false,
                is_file: true,
                is_reparse: false,
                size: 100,
                last_write_time: WINDOWS_EPOCH_DIFF_100NS as u64 + 10,
                dev: 7,
                ino: 11,
                link_count: 1,
                identity_error: None,
                error: None,
            };
            Ok(vec![mk(r"D:\scan\a.txt"), mk(r"D:\scan\b.txt")])
        }
    }

    #[test]
    fn backfills_hardlink_link_count_and_tolerates_metadata_failure() {
        for child_meta_ok in [true, false] {
            let backend = WalkerBackend::new(FastDupFs { child_meta_ok });
            let outcome = backend.scan(&request(100), &policy(), &rules()).unwrap();
            let inv = &outcome.inventory;
            assert_eq!(inv.hardlink_stats.duplicate_files, 1);
            assert_eq!(inv.hardlink_stats.saved_bytes, 100);
            assert_eq!(inv.errors_count, 0);
            let a = inv.records.iter().find(|r| r.path == r"D:\scan\a.txt").unwrap();
            let b = inv.records.iter().find(|r| r.path == r"D:\scan\b.txt").unwrap();
            assert_eq!(b.physical_size_bytes, 0);
            let expected_lc = if child_meta_ok { 2 } else { 1 };
            assert_eq!(a.link_count, expected_lc);
            assert_eq!(b.link_count, expected_lc);
            assert_eq!(a.dev, 7);
            assert_eq!(a.ino, 11);
        }
    }

    #[test]
    fn truncates_at_max_entries() {
        let mut fs = MockFs::default();
        fs.add_dir(r"D:\scan", &[r"D:\scan\a.txt", r"D:\scan\b.txt", r"D:\scan\c.txt"]);
        fs.add_file(r"D:\scan\a.txt", 1, 1, false);
        fs.add_file(r"D:\scan\b.txt", 1, 2, false);
        fs.add_file(r"D:\scan\c.txt", 1, 3, false);
        let backend = WalkerBackend::new(fs);
        let outcome = backend.scan(&request(2), &policy(), &rules()).unwrap();
        assert!(outcome.inventory.truncated);
        assert_eq!(outcome.inventory.abort_reason.as_deref(), Some("max_entries"));
        assert_eq!(outcome.inventory.entries_scanned, 2);
    }

    #[test]
    fn converts_filetime_to_python_compatible_nanoseconds() {
        assert_eq!(filetime_to_unix_ns(0), 0);
        let unix_epoch_ft = WINDOWS_EPOCH_DIFF_100NS as u64;
        assert_eq!(filetime_to_unix_ns(unix_epoch_ft), 0);
        assert_eq!(filetime_to_unix_ns(unix_epoch_ft + 123), 12_300);
    }
}