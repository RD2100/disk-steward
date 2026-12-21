//! Filesystem abstraction consumed by the scanner. Future NTFS/MFT or mock
//! backends implement this trait without changing scanner logic.

pub mod win_enum;
pub mod windows;

use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsError {
    pub message: String,
}

impl FsError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for FsError {}

#[derive(Debug, Clone)]
pub struct EntryMeta {
    pub is_dir: bool,
    pub is_file: bool,
    pub is_reparse: bool,
    pub size: u64,
    /// Windows FILETIME (100ns ticks since 1601 UTC).
    pub last_write_time: u64,
    /// Python-compatible st_dev (64-bit FILE_ID_INFO volume serial), 0 on error.
    pub dev: u64,
    /// Python-compatible st_ino (low 64 bits of FILE_ID_INFO file id), 0 on error.
    pub ino: u64,
    pub link_count: u32,
    pub identity_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DirEntryInfo {
    pub path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_reparse: bool,
    pub size: u64,
    pub last_write_time: u64,
    pub dev: u64,
    pub ino: u64,
    pub link_count: u32,
    pub identity_error: Option<String>,
    /// Per-entry metadata failure for the default slow path; `None` for fast-path entries.
    pub error: Option<String>,
}

impl DirEntryInfo {
    pub fn from_meta(path: String, meta: EntryMeta) -> Self {
        Self {
            path,
            is_dir: meta.is_dir,
            is_file: meta.is_file,
            is_reparse: meta.is_reparse,
            size: meta.size,
            last_write_time: meta.last_write_time,
            dev: meta.dev,
            ino: meta.ino,
            link_count: meta.link_count,
            identity_error: meta.identity_error,
            error: None,
        }
    }
}

pub trait FsProbe {
    fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError>;
    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, FsError>;

    /// Default portable implementation: `read_dir` plus per-entry `metadata`.
    /// Windows overrides this with a batched directory enumeration fast path;
    /// metadata failures are returned as per-entry error records instead of
    /// aborting the whole directory (matching the legacy walker semantics).
    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryInfo>, FsError> {
        default_read_dir_entries(self, path)
    }
}

pub(crate) fn default_read_dir_entries<F: FsProbe + ?Sized>(
    fs: &F,
    path: &Path,
) -> Result<Vec<DirEntryInfo>, FsError> {
    let paths = fs.read_dir(path)?;
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let path_text = p.to_string_lossy().to_string();
        match fs.metadata(&p) {
            Ok(meta) => out.push(DirEntryInfo::from_meta(path_text, meta)),
            Err(err) => out.push(DirEntryInfo {
                path: path_text,
                is_dir: false,
                is_file: false,
                is_reparse: false,
                size: 0,
                last_write_time: 0,
                dev: 0,
                ino: 0,
                link_count: 0,
                identity_error: None,
                error: Some(err.message),
            }),
        }
    }
    Ok(out)
}

pub use windows::WindowsFs;

pub const WINDOWS_EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

/// Convert Windows FILETIME (100ns since 1601) to Unix epoch nanoseconds,
/// matching Python `os.lstat().st_mtime_ns` on Windows. Negative or oversize
/// values are clamped to [0, i64::MAX].
pub fn filetime_to_unix_ns(ft: u64) -> i64 {
    let delta = ft as i128 - WINDOWS_EPOCH_DIFF_100NS;
    let ns = delta.saturating_mul(100);
    ns.clamp(0, i64::MAX as i128) as i64
}