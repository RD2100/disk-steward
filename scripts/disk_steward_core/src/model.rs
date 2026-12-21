//! JSON data contracts shared by the scanner, output writer, and downstream
//! Python workflow. Field names and units intentionally match the stage-1
//! inventory schema; new fields are additive only.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1";
pub const ENGINE_NAME: &str = "rust-core";
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub backend: String,
}

impl EngineInfo {
    pub fn new(backend: &str) -> Self {
        Self {
            name: ENGINE_NAME.to_string(),
            version: ENGINE_VERSION.to_string(),
            backend: backend.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HardlinkStats {
    pub duplicate_files: u64,
    pub saved_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RiskCounts {
    pub safe: u64,
    pub review: u64,
    pub locked: u64,
    pub backup_required: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub path: String,
    /// One of "dir", "file", or "error".
    pub kind: String,
    /// Logical aggregated size for directories, file size for files.
    pub size_bytes: u64,
    /// Native lstat size used for identity checks (matches Python native_size).
    pub native_size: u64,
    /// Hardlink-deduplicated physical contribution.
    pub physical_size_bytes: u64,
    pub file_count: u64,
    pub mtime_ns: i64,
    pub dev: u64,
    pub ino: u64,
    pub link_count: u32,
    pub contains_reparse: bool,
    pub error: Option<String>,
    pub identity_error: Option<String>,
}

impl Record {
    pub fn error_record(path: &str, message: String) -> Self {
        Self {
            path: path.to_string(),
            kind: "error".to_string(),
            size_bytes: 0,
            native_size: 0,
            physical_size_bytes: 0,
            file_count: 0,
            mtime_ns: 0,
            dev: 0,
            ino: 0,
            link_count: 0,
            contains_reparse: false,
            error: Some(message),
            identity_error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub schema_version: String,
    pub rule_version: String,
    pub engine: EngineInfo,
    pub root: String,
    pub scanned_at: String,
    pub truncated: bool,
    pub abort_reason: Option<String>,
    pub entries_scanned: u64,
    pub errors_count: u64,
    pub hardlink_stats: HardlinkStats,
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopDir {
    pub path: String,
    pub size_bytes: u64,
    pub physical_size_bytes: u64,
    pub file_count: u64,
    pub contains_reparse: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopFile {
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub schema_version: String,
    pub rule_version: String,
    pub engine: EngineInfo,
    pub root: String,
    pub scanned_at: String,
    pub entries: u64,
    pub files: u64,
    pub dirs: u64,
    pub total_bytes: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub truncated: bool,
    pub abort_reason: Option<String>,
    pub errors_count: u64,
    pub hardlink_duplicates: u64,
    pub hardlink_saved_bytes: u64,
    pub risk_counts: RiskCounts,
    pub candidates_count: u64,
    pub locked_count: u64,
    pub source_inventory_sha256: String,
    pub top_dirs: Vec<TopDir>,
    pub top_files: Vec<TopFile>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub max_entries: u64,
    pub max_seconds: f64,
}

#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub inventory: Inventory,
    pub risk_counts: RiskCounts,
    pub candidates_count: u64,
    pub locked_count: u64,
}

impl ScanOutcome {
    pub fn build_summary(&self, top_n: usize, inventory_sha: &str) -> Summary {
        let records = &self.inventory.records;
        let files: Vec<&Record> = records.iter().filter(|r| r.kind == "file").collect();
        let dirs: Vec<&Record> = records.iter().filter(|r| r.kind == "dir").collect();
        let logical_bytes: u64 = files.iter().map(|r| r.size_bytes).sum();
        let physical_bytes: u64 = files.iter().map(|r| r.physical_size_bytes).sum();

        let mut top_dirs_sorted: Vec<&Record> = dirs.clone();
        top_dirs_sorted.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        let top_files_sorted: Vec<&Record> = {
            let mut v = files.clone();
            v.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.path.cmp(&b.path))
            });
            v
        };

        Summary {
            schema_version: self.inventory.schema_version.clone(),
            rule_version: self.inventory.rule_version.clone(),
            engine: self.inventory.engine.clone(),
            root: self.inventory.root.clone(),
            scanned_at: self.inventory.scanned_at.clone(),
            entries: self.inventory.entries_scanned,
            files: files.len() as u64,
            dirs: dirs.len() as u64,
            total_bytes: logical_bytes,
            logical_bytes,
            physical_bytes,
            truncated: self.inventory.truncated,
            abort_reason: self.inventory.abort_reason.clone(),
            errors_count: self.inventory.errors_count,
            hardlink_duplicates: self.inventory.hardlink_stats.duplicate_files,
            hardlink_saved_bytes: self.inventory.hardlink_stats.saved_bytes,
            risk_counts: self.risk_counts.clone(),
            candidates_count: self.candidates_count,
            locked_count: self.locked_count,
            source_inventory_sha256: inventory_sha.to_string(),
            top_dirs: top_dirs_sorted
                .into_iter()
                .take(top_n)
                .map(|r| TopDir {
                    path: r.path.clone(),
                    size_bytes: r.size_bytes,
                    physical_size_bytes: r.physical_size_bytes,
                    file_count: r.file_count,
                    contains_reparse: r.contains_reparse,
                })
                .collect(),
            top_files: top_files_sorted
                .into_iter()
                .take(top_n)
                .map(|r| TopFile {
                    path: r.path.clone(),
                    size_bytes: r.size_bytes,
                })
                .collect(),
        }
    }
}

// ---- R2 workflow contracts (plan / precheck / approval) ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanCandidate {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub native_size: u64,
    pub file_count: u64,
    pub mtime_ns: i64,
    pub dev: u64,
    pub ino: u64,
    pub identity_stable: bool,
    pub has_reparse_inside: bool,
    pub risk: String,
    pub reason: String,
    pub backup_required: bool,
    pub allowed_actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedItem {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub native_size: u64,
    pub file_count: u64,
    pub mtime_ns: i64,
    pub dev: u64,
    pub ino: u64,
    pub risk: String,
    pub reason: String,
    pub allowed_actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanDocument {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub rule_version: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub source_inventory_sha256: String,
    pub candidates: Vec<PlanCandidate>,
    #[serde(default)]
    pub locked_items: Vec<LockedItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrecheckItem {
    pub id: String,
    pub ok: bool,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrecheckResult {
    pub checked_at: String,
    pub plan_hash: String,
    pub ids: Vec<String>,
    pub ok: bool,
    pub errors: Vec<String>,
    pub items: Vec<PrecheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDocument {
    pub schema_version: String,
    pub plan_hash: String,
    pub ids: Vec<String>,
    pub approved_at: String,
    pub expires_at: String,
    pub approval_source: String,
    pub confirmation_text: String,
    pub confirmation_sha256: String,
    pub confirmed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_ref: Option<String>,
    pub approval_hash: String,
}