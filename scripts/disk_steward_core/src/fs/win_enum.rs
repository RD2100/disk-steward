//! Batched NTFS directory enumeration fast path.
//!
//! `GetFileInformationByHandleEx(FileIdBothDirectoryInfo)` returns one or more
//! `FILE_ID_BOTH_DIR_INFO` records per directory handle, avoiding per-entry
//! `CreateFileW` identity queries on slow disks. The parser and enumeration
//! loop are separated from the Win32 calls via `DirEnumSyscalls` so error and
//! multi-batch behavior can be unit-tested deterministically.

use super::windows::wide_path;
use super::DirEntryInfo;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const FILE_LIST_DIRECTORY: u32 = 0x0001;
const SHARE_ALL: u32 = 0x7;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

// winbase.h FILE_INFO_BY_HANDLE_CLASS order.
const FILE_ID_BOTH_DIR_INFO_CLASS: u32 = 10;
const FILE_ID_BOTH_DIR_RESTART_INFO_CLASS: u32 = 11;
const FILE_ID_INFO_CLASS: u32 = 18;

const ERROR_INVALID_FUNCTION: i32 = 1;
const ERROR_NO_MORE_FILES: i32 = 18;
const ERROR_NOT_SUPPORTED: i32 = 50;
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_MORE_DATA: i32 = 234;

const HEADER_SIZE: usize = std::mem::size_of::<FileIdBothDirHeader>();
const INITIAL_BUFFER_BYTES: usize = 64 * 1024;
const MAX_BUFFER_BYTES: usize = 1024 * 1024;

// Offset constants verified against `FileIdBothDirHeader` in tests below.
const OFF_NEXT: usize = 0;
const OFF_LAST_WRITE: usize = 24;
const OFF_END_OF_FILE: usize = 40;
const OFF_ATTRIBUTES: usize = 56;
const OFF_FILE_NAME_LENGTH: usize = 60;
const OFF_FILE_ID: usize = 96;

const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;

#[repr(C)]
struct FileIdBothDirHeader {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    ea_size: u32,
    short_name_length: u8,
    reserved1: u8,
    short_name: [u16; 12],
    file_id: i64,
}

#[repr(C)]
struct FileIdInfo {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    fn GetFileInformationByHandleEx(
        h_file: *mut c_void,
        file_information_class: u32,
        lp_file_information: *mut c_void,
        dw_buffer_size: u32,
    ) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetVolumePathNameW(
        lpsz_file_name: *const u16,
        lpsz_volume_path_name: *mut u16,
        cch_buffer_length: u32,
    ) -> i32;
    fn GetVolumeInformationW(
        lp_root_path_name: *const u16,
        lp_volume_name_buffer: *mut u16,
        n_volume_name_size: u32,
        lp_volume_serial_number: *mut u32,
        lp_maximum_component_length: *mut u32,
        lp_file_system_flags: *mut u32,
        lp_file_system_name_buffer: *mut u16,
        n_file_system_name_size: u32,
    ) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOutcome {
    /// GetFileInformationByHandleEx returned TRUE; buffer has a complete batch.
    Complete,
    /// GetFileInformationByHandleEx returned FALSE with ERROR_MORE_DATA.
    MoreData,
    /// GetFileInformationByHandleEx returned FALSE with ERROR_NO_MORE_FILES.
    NoMoreFiles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnumReadError {
    Unsupported(String),
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnumFailure {
    /// Whole-directory slow path fallback (partial entries already discarded).
    Fallback(String),
    Io(String),
}

pub trait DirEnumSyscalls {
    type Handle;
    fn open_dir_handle(&self, path: &Path) -> Result<Self::Handle, String>;
    fn query_volume_serial(&self, handle: &Self::Handle) -> Result<u64, String>;
    fn read_batch(
        &self,
        handle: &Self::Handle,
        restart: bool,
        buf: &mut [u64],
    ) -> Result<BatchOutcome, EnumReadError>;
    fn close(&self, handle: Self::Handle);
}

pub(crate) struct Win32DirSyscalls;

impl DirEnumSyscalls for Win32DirSyscalls {
    type Handle = *mut c_void;

    fn open_dir_handle(&self, path: &Path) -> Result<Self::Handle, String> {
        let wide = wide_path(path).map_err(|e| e.message)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateFileW(directory) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(handle)
    }

    fn query_volume_serial(&self, handle: &Self::Handle) -> Result<u64, String> {
        let mut info = FileIdInfo {
            volume_serial_number: 0,
            file_id: [0u8; 16],
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                *handle,
                FILE_ID_INFO_CLASS,
                &mut info as *mut FileIdInfo as *mut c_void,
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetFileInformationByHandleEx(FileIdInfo) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(info.volume_serial_number)
    }

    fn read_batch(
        &self,
        handle: &Self::Handle,
        restart: bool,
        buf: &mut [u64],
    ) -> Result<BatchOutcome, EnumReadError> {
        let class = if restart {
            FILE_ID_BOTH_DIR_RESTART_INFO_CLASS
        } else {
            FILE_ID_BOTH_DIR_INFO_CLASS
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                *handle,
                class,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * std::mem::size_of::<u64>()) as u32,
            )
        };
        if ok != 0 {
            return Ok(BatchOutcome::Complete);
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error().unwrap_or(0) {
            ERROR_NO_MORE_FILES => Ok(BatchOutcome::NoMoreFiles),
            ERROR_MORE_DATA => Ok(BatchOutcome::MoreData),
            ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION => {
                Err(EnumReadError::Unsupported(err.to_string()))
            }
            _ => Err(EnumReadError::Io(err.to_string())),
        }
    }

    fn close(&self, handle: Self::Handle) {
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(bytes)
}

fn read_i64(buf: &[u8], off: usize) -> i64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[off..off + 8]);
    i64::from_le_bytes(bytes)
}

/// Parse a zero-initialized buffer filled by `FileIdBothDirectoryInfo`.
/// When `allow_incomplete_tail` is true (ERROR_MORE_DATA), a truncated/zero
/// tail after complete entries is ignored; otherwise malformed entries error.
pub fn parse_dir_buffer(
    buffer: &[u8],
    dir_path: &Path,
    volume_serial: u64,
    allow_incomplete_tail: bool,
) -> Result<(Vec<DirEntryInfo>, bool), String> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    loop {
        if offset + HEADER_SIZE > buffer.len() {
            if allow_incomplete_tail {
                return Ok((entries, true));
            }
            return Err(format!("directory buffer truncated at offset {offset}"));
        }
        let next_raw = read_u32(buffer, offset + OFF_NEXT);
        let name_len_raw = read_u32(buffer, offset + OFF_FILE_NAME_LENGTH);
        if name_len_raw == 0 {
            if allow_incomplete_tail {
                return Ok((entries, true));
            }
            return Err(format!("zero-length filename at offset {offset}"));
        }
        let name_len = name_len_raw as usize;
        if name_len % 2 != 0 {
            return Err(format!("odd filename length {name_len} at offset {offset}"));
        }
        let name_start = offset + HEADER_SIZE;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "filename length overflow".to_string())?;
        if name_end > buffer.len() {
            if allow_incomplete_tail {
                return Ok((entries, true));
            }
            return Err(format!(
                "filename exceeds buffer at offset {offset}: end {name_end} > {}",
                buffer.len()
            ));
        }
        let mut units = Vec::with_capacity(name_len / 2);
        for chunk in buffer[name_start..name_end].chunks_exact(2) {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let name = String::from_utf16_lossy(&units);
        if name != "." && name != ".." {
            let attrs = read_u32(buffer, offset + OFF_ATTRIBUTES);
            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let is_file = !is_dir && !is_reparse;
            let eof = read_i64(buffer, offset + OFF_END_OF_FILE);
            let file_id = read_i64(buffer, offset + OFF_FILE_ID) as u64;
            let mut identity_error = None;
            if file_id == 0 {
                identity_error = Some("FileIdBothDirectoryInfo returned zero file id".to_string());
            } else if !is_dir && eof < 0 {
                identity_error = Some("FileIdBothDirectoryInfo returned negative size".to_string());
            }
            let size = if is_dir { 0 } else { eof.max(0) as u64 };
            entries.push(DirEntryInfo {
                path: dir_path.join(&name).to_string_lossy().to_string(),
                is_dir,
                is_file,
                is_reparse,
                size,
                last_write_time: read_i64(buffer, offset + OFF_LAST_WRITE) as u64,
                dev: volume_serial,
                ino: file_id,
                link_count: 1,
                identity_error,
                error: None,
            });
        }
        let next_off = next_raw as usize;
        if next_off == 0 {
            return Ok((entries, false));
        }
        if next_off < HEADER_SIZE {
            return Err(format!("invalid NextEntryOffset {next_off} at {offset}"));
        }
        let new_offset = offset
            .checked_add(next_off)
            .ok_or_else(|| "NextEntryOffset overflow".to_string())?;
        if new_offset > buffer.len() || new_offset + HEADER_SIZE > buffer.len() {
            if allow_incomplete_tail {
                return Ok((entries, true));
            }
            return Err(format!(
                "NextEntryOffset exceeds buffer at offset {offset} -> {new_offset}"
            ));
        }
        offset = new_offset;
    }
}

pub fn enumerate_dir_with<S: DirEnumSyscalls>(
    sys: &S,
    path: &Path,
) -> Result<Vec<DirEntryInfo>, EnumFailure> {
    let handle = sys.open_dir_handle(path).map_err(EnumFailure::Fallback)?;
    let volume = match sys.query_volume_serial(&handle) {
        Ok(v) => v,
        Err(e) => {
            sys.close(handle);
            return Err(EnumFailure::Fallback(e));
        }
    };
    let mut buf = vec![0u64; INITIAL_BUFFER_BYTES / std::mem::size_of::<u64>()];
    let mut entries: Vec<DirEntryInfo> = Vec::new();
    let mut restart = true;
    loop {
        buf.fill(0);
        let outcome = match sys.read_batch(&handle, restart, &mut buf) {
            Ok(o) => o,
            Err(EnumReadError::Unsupported(e)) => {
                sys.close(handle);
                return Err(EnumFailure::Fallback(e));
            }
            Err(EnumReadError::Io(e)) => {
                sys.close(handle);
                return Err(EnumFailure::Io(e));
            }
        };
        if matches!(outcome, BatchOutcome::NoMoreFiles) {
            break;
        }
        let allow_incomplete = matches!(outcome, BatchOutcome::MoreData);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr() as *const u8,
                buf.len() * std::mem::size_of::<u64>(),
            )
        };
        let (batch, _incomplete) = match parse_dir_buffer(bytes, path, volume, allow_incomplete)
        {
            Ok(v) => v,
            Err(e) => {
                sys.close(handle);
                return Err(EnumFailure::Io(e));
            }
        };
        if batch.is_empty() && allow_incomplete {
            // Buffer could not fit even one complete entry: discard everything
            // and restart this directory with a larger buffer.
            let current_bytes = buf.len() * std::mem::size_of::<u64>();
            let next_bytes = current_bytes * 2;
            if next_bytes > MAX_BUFFER_BYTES {
                sys.close(handle);
                return Err(EnumFailure::Io(
                    "directory entry exceeds 1 MiB buffer".to_string(),
                ));
            }
            buf = vec![0u64; next_bytes / std::mem::size_of::<u64>()];
            entries.clear();
            restart = true;
            continue;
        }
        entries.extend(batch);
        if allow_incomplete {
            // Continue regular enumeration; do not restart mid-directory.
            restart = false;
        } else {
            restart = false;
        }
    }
    sys.close(handle);
    Ok(entries)
}

fn ntfs_cache() -> &'static Mutex<HashMap<String, bool>> {
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_ntfs_filesystem_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("NTFS")
}

/// True only when the directory's volume filesystem name is NTFS. All other
/// filesystems or lookup failures use the portable slow path.
pub fn volume_supports_fast_path(path: &Path) -> bool {
    let wide = match wide_path(path) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut root_buf = [0u16; 1024];
    let ok = unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            root_buf.as_mut_ptr(),
            root_buf.len() as u32,
        )
    };
    if ok == 0 {
        return false;
    }
    let end = root_buf.iter().position(|&c| c == 0).unwrap_or(root_buf.len());
    let root = String::from_utf16_lossy(&root_buf[..end]);
    let key = root.to_lowercase();
    if let Ok(cache) = ntfs_cache().lock() {
        if let Some(v) = cache.get(&key) {
            return *v;
        }
    }
    let supported = match wide_path(Path::new(&root)) {
        Ok(root_wide) => {
            let mut name_buf = [0u16; 64];
            let ok2 = unsafe {
                GetVolumeInformationW(
                    root_wide.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    name_buf.as_mut_ptr(),
                    name_buf.len() as u32,
                )
            };
            if ok2 == 0 {
                false
            } else {
                let n_end = name_buf.iter().position(|&c| c == 0).unwrap_or(name_buf.len());
                let fs_name = String::from_utf16_lossy(&name_buf[..n_end]);
                is_ntfs_filesystem_name(&fs_name)
            }
        }
        Err(_) => false,
    };
    if let Ok(mut cache) = ntfs_cache().lock() {
        cache.insert(key, supported);
    }
    supported
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{FsProbe, WindowsFs};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::path::PathBuf;

    fn assert_header_offsets() {
        let header_isize = std::mem::size_of::<FileIdBothDirHeader>();
        assert_eq!(header_isize, 104);
        let h = FileIdBothDirHeader {
            next_entry_offset: 0,
            file_index: 0,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            change_time: 0,
            end_of_file: 0,
            allocation_size: 0,
            file_attributes: 0,
            file_name_length: 0,
            ea_size: 0,
            short_name_length: 0,
            reserved1: 0,
            short_name: [0; 12],
            file_id: 0,
        };
        let base = &h as *const _ as usize;
        let off = |p: *const u8| p as usize - base;
        assert_eq!(off(&h.next_entry_offset as *const u32 as *const u8), 0);
        assert_eq!(off(&h.last_write_time as *const i64 as *const u8), 24);
        assert_eq!(off(&h.end_of_file as *const i64 as *const u8), 40);
        assert_eq!(off(&h.file_attributes as *const u32 as *const u8), 56);
        assert_eq!(off(&h.file_name_length as *const u32 as *const u8), 60);
        assert_eq!(off(&h.file_id as *const i64 as *const u8), 96);
    }

    fn entry_bytes(
        name: &str,
        attrs: u32,
        size: i64,
        last_write: i64,
        file_id: i64,
    ) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut b = vec![0u8; HEADER_SIZE + units.len() * 2];
        b[OFF_ATTRIBUTES..OFF_ATTRIBUTES + 4].copy_from_slice(&attrs.to_le_bytes());
        b[OFF_FILE_NAME_LENGTH..OFF_FILE_NAME_LENGTH + 4]
            .copy_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        b[OFF_END_OF_FILE..OFF_END_OF_FILE + 8].copy_from_slice(&size.to_le_bytes());
        b[OFF_LAST_WRITE..OFF_LAST_WRITE + 8].copy_from_slice(&last_write.to_le_bytes());
        b[OFF_FILE_ID..OFF_FILE_ID + 8].copy_from_slice(&file_id.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            b[HEADER_SIZE + i * 2..HEADER_SIZE + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        b
    }

    fn make_batch(entries: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        let total = entries.len();
        for (i, mut e) in entries.into_iter().enumerate() {
            let len = e.len();
            let next = if i + 1 == total { 0 } else { len as u32 };
            e[OFF_NEXT..OFF_NEXT + 4].copy_from_slice(&next.to_le_bytes());
            out.extend_from_slice(&e);
        }
        out
    }

    #[test]
    fn parser_handles_unicode_flags_and_zero_id() {
        assert_header_offsets();
        let dir = Path::new(r"D:\scan");
        let batch = make_batch(vec![
            entry_bytes("a.txt", 0x20, 123, 116_444_736_000_000_123, 42),
            entry_bytes("目录", 0x10, 0, 116_444_736_000_000_456, 43),
            entry_bytes("link", 0x400 | 0x10, 0, 0, 44),
            entry_bytes("zero.txt", 0x20, 9, 0, 0),
        ]);
        let (entries, incomplete) = parse_dir_buffer(&batch, dir, 7, false).unwrap();
        assert!(!incomplete);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].path, r"D:\scan\a.txt");
        assert!(entries[0].is_file && !entries[0].is_dir && !entries[0].is_reparse);
        assert_eq!(entries[0].size, 123);
        assert_eq!(entries[0].dev, 7);
        assert_eq!(entries[0].ino, 42);
        assert_eq!(entries[0].last_write_time, 116_444_736_000_000_123);
        assert_eq!(entries[0].link_count, 1);
        assert!(entries[0].identity_error.is_none());
        assert_eq!(entries[1].path, r"D:\scan\目录");
        assert!(entries[1].is_dir);
        assert_eq!(entries[1].size, 0);
        assert!(entries[2].is_reparse && !entries[2].is_file);
        assert_eq!(entries[3].ino, 0);
        assert!(entries[3].identity_error.is_some());
    }

    #[test]
    fn parser_rejects_malformed_and_accepts_incomplete_tail() {
        let dir = Path::new(r"D:\scan");
        // Odd filename length.
        let mut bad = entry_bytes("abc", 0x20, 1, 0, 5);
        bad[OFF_FILE_NAME_LENGTH..OFF_FILE_NAME_LENGTH + 4].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_dir_buffer(&bad, dir, 1, false).is_err());
        // NextEntryOffset smaller than header.
        let mut bad2 = entry_bytes("abc", 0x20, 1, 0, 5);
        bad2[OFF_NEXT..OFF_NEXT + 4].copy_from_slice(&4u32.to_le_bytes());
        assert!(parse_dir_buffer(&bad2, dir, 1, false).is_err());
        // Truncate filename bytes.
        let good = entry_bytes("abcdef", 0x20, 1, 0, 5);
        assert!(parse_dir_buffer(&good[..good.len() - 2], dir, 1, false).is_err());
        let (partial, incomplete) =
            parse_dir_buffer(&good[..good.len() - 2], dir, 1, true).unwrap();
        assert!(partial.is_empty());
        assert!(incomplete);
        // Valid first entry with NextEntryOffset pointing at zero tail under MoreData.
        let mut batch = make_batch(vec![entry_bytes("ok.txt", 0x20, 7, 0, 9)]);
        let first_len = batch.len() as u32;
        batch[OFF_NEXT..OFF_NEXT + 4].copy_from_slice(&first_len.to_le_bytes());
        batch.extend(vec![0u8; HEADER_SIZE + 16]);
        let (entries, incomplete) = parse_dir_buffer(&batch, dir, 1, true).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(incomplete);
        assert!(parse_dir_buffer(&batch, dir, 1, false).is_err());
        // Dots are skipped.
        let dots = make_batch(vec![
            entry_bytes(".", 0x10, 0, 0, 1),
            entry_bytes("..", 0x10, 0, 0, 2),
            entry_bytes("real", 0x10, 0, 0, 3),
        ]);
        let (entries, _) = parse_dir_buffer(&dots, dir, 1, false).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, r"D:\scan\real");
    }

    #[derive(Clone)]
    enum MockBatch {
        Raw(Vec<u8>, BatchOutcome),
        Unsupported,
        Io,
    }

    struct MockSys {
        batches: RefCell<VecDeque<MockBatch>>,
        calls: RefCell<Vec<(bool, usize)>>,
        open_err: Option<String>,
        vol_err: Option<String>,
        closed: RefCell<usize>,
    }

    impl MockSys {
        fn new(batches: Vec<MockBatch>) -> Self {
            Self {
                batches: RefCell::new(batches.into()),
                calls: RefCell::new(Vec::new()),
                open_err: None,
                vol_err: None,
                closed: RefCell::new(0),
            }
        }
    }

    impl DirEnumSyscalls for MockSys {
        type Handle = usize;
        fn open_dir_handle(&self, _path: &Path) -> Result<usize, String> {
            if let Some(e) = &self.open_err {
                return Err(e.clone());
            }
            Ok(1)
        }
        fn query_volume_serial(&self, _handle: &usize) -> Result<u64, String> {
            if let Some(e) = &self.vol_err {
                return Err(e.clone());
            }
            Ok(99)
        }
        fn read_batch(
            &self,
            _handle: &usize,
            restart: bool,
            buf: &mut [u64],
        ) -> Result<BatchOutcome, EnumReadError> {
            let bytes_len = buf.len() * 8;
            self.calls.borrow_mut().push((restart, bytes_len));
            let item = self.batches.borrow_mut().pop_front().unwrap_or(MockBatch::Raw(
                Vec::new(),
                BatchOutcome::NoMoreFiles,
            ));
            match item {
                MockBatch::Raw(bytes, outcome) => {
                    assert!(bytes.len() <= bytes_len, "mock bytes exceed buf");
                    let dst = unsafe {
                        std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, bytes_len)
                    };
                    dst[..bytes.len()].copy_from_slice(&bytes);
                    Ok(outcome)
                }
                MockBatch::Unsupported => Err(EnumReadError::Unsupported("unsupported".into())),
                MockBatch::Io => Err(EnumReadError::Io("boom".into())),
            }
        }
        fn close(&self, _handle: usize) {
            *self.closed.borrow_mut() += 1;
        }
    }

    #[test]
    fn enumeration_multi_batch_and_more_data_tail() {
        let path = Path::new(r"D:\scan");
        let b1 = make_batch(vec![
            entry_bytes("a.txt", 0x20, 1, 0, 1),
            entry_bytes("b.txt", 0x20, 2, 0, 2),
        ]);
        let b2 = make_batch(vec![entry_bytes("c.txt", 0x20, 3, 0, 3)]);
        let sys = MockSys::new(vec![
            MockBatch::Raw(b1, BatchOutcome::Complete),
            MockBatch::Raw(b2, BatchOutcome::MoreData),
            MockBatch::Raw(Vec::new(), BatchOutcome::NoMoreFiles),
        ]);
        let entries = enumerate_dir_with(&sys, path).unwrap();
        let names: Vec<String> = entries
            .iter()
            .map(|e| Path::new(&e.path).file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
        assert_eq!(entries[0].dev, 99);
        let calls = sys.calls.borrow();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].0);
        assert!(!calls[1].0);
        assert!(!calls[2].0);
        assert_eq!(*sys.closed.borrow(), 1);
    }

    #[test]
    fn more_data_no_entries_expands_and_restarts_without_duplicates() {
        let path = Path::new(r"D:\scan");
        let b1 = make_batch(vec![entry_bytes("a.txt", 0x20, 1, 0, 1)]);
        let b2 = make_batch(vec![entry_bytes("a.txt", 0x20, 1, 0, 1)]);
        let sys = MockSys::new(vec![
            MockBatch::Raw(b1, BatchOutcome::Complete),
            MockBatch::Raw(Vec::new(), BatchOutcome::MoreData),
            MockBatch::Raw(b2, BatchOutcome::Complete),
            MockBatch::Raw(Vec::new(), BatchOutcome::NoMoreFiles),
        ]);
        let entries = enumerate_dir_with(&sys, path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ino, 1);
        let calls = sys.calls.borrow();
        assert_eq!(calls.len(), 4);
        assert!(calls[0].0);
        assert!(!calls[1].0);
        assert!(calls[2].0);
        assert!(calls[2].1 > calls[0].1);
        assert!(!calls[3].0);
        assert_eq!(*sys.closed.borrow(), 1);
    }

    #[test]
    fn fallback_discards_partial_and_io_errors() {
        let path = Path::new(r"D:\scan");
        let b1 = make_batch(vec![entry_bytes("a.txt", 0x20, 1, 0, 1)]);
        let sys = MockSys::new(vec![
            MockBatch::Raw(b1.clone(), BatchOutcome::Complete),
            MockBatch::Unsupported,
        ]);
        assert!(matches!(
            enumerate_dir_with(&sys, path),
            Err(EnumFailure::Fallback(_))
        ));
        assert_eq!(*sys.closed.borrow(), 1);

        let mut open_fail = MockSys::new(vec![]);
        open_fail.open_err = Some("no handle".into());
        assert!(matches!(
            enumerate_dir_with(&open_fail, path),
            Err(EnumFailure::Fallback(_))
        ));
        let mut vol_fail = MockSys::new(vec![]);
        vol_fail.vol_err = Some("no serial".into());
        assert!(matches!(
            enumerate_dir_with(&vol_fail, path),
            Err(EnumFailure::Fallback(_))
        ));
        assert_eq!(*vol_fail.closed.borrow(), 1);

        let io_fail = MockSys::new(vec![
            MockBatch::Raw(b1, BatchOutcome::Complete),
            MockBatch::Io,
        ]);
        assert!(matches!(
            enumerate_dir_with(&io_fail, path),
            Err(EnumFailure::Io(_))
        ));
        assert_eq!(*io_fail.closed.borrow(), 1);
        // Unsupported at first batch also fallback.
        let unsupported = MockSys::new(vec![MockBatch::Unsupported]);
        assert!(matches!(
            enumerate_dir_with(&unsupported, path),
            Err(EnumFailure::Fallback(_))
        ));
    }

    #[test]
    fn filesystem_name_gate_is_ntfs_only() {
        assert!(is_ntfs_filesystem_name("NTFS"));
        assert!(is_ntfs_filesystem_name("ntfs"));
        assert!(!is_ntfs_filesystem_name("FAT32"));
        assert!(!is_ntfs_filesystem_name("exFAT"));
        assert!(!is_ntfs_filesystem_name("ReFS"));
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "disk-steward-r3-unit-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn real_ntfs_fast_path_used_and_matches_metadata() {
        let base = unique_temp_dir("match");
        std::fs::create_dir_all(&base).unwrap();
        let sub = base.join("子目录");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(base.join("unicode-中文.txt"), b"hello").unwrap();
        std::fs::write(sub.join("inside.bin"), vec![7u8; 4096]).unwrap();
        let junction = base.join("junction");
        let target = sub.clone();
        let junction_ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().unwrap(),
                target.to_str().unwrap(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        let fs = WindowsFs::new();
        let (entries, used_fast) = fs.read_dir_entries_impl(&base).unwrap();
        assert!(used_fast, "real NTFS directory must use fast path");
        assert_eq!(entries.len(), if junction_ok { 3 } else { 2 });
        let by_name: HashMap<String, DirEntryInfo> = entries
            .iter()
            .map(|e| {
                (
                    Path::new(&e.path)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                    e.clone(),
                )
            })
            .collect();
        let file = by_name.get("unicode-中文.txt").unwrap();
        let meta = fs.metadata(Path::new(&file.path)).unwrap();
        assert_eq!(file.dev, meta.dev);
        assert_eq!(file.ino, meta.ino);
        assert_eq!(file.last_write_time, meta.last_write_time);
        assert_eq!(file.size, meta.size);
        assert_eq!(file.error, None);
        assert!(file.identity_error.is_none());
        let dir = by_name.get("子目录").unwrap();
        let dmeta = fs.metadata(Path::new(&dir.path)).unwrap();
        assert_eq!(dir.dev, dmeta.dev);
        assert_eq!(dir.ino, dmeta.ino);
        assert_eq!(dir.size, 0);
        assert_eq!(dmeta.size, 0);
        assert!(dir.is_dir);
        if junction_ok {
            let j = by_name.get("junction").unwrap();
            assert!(j.is_reparse, "junction must be marked reparse");
            let _ = std::fs::remove_dir(&junction);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn real_ntfs_large_directory_multi_batch() {
        let base = unique_temp_dir("bigdir");
        std::fs::create_dir_all(&base).unwrap();
        let pad = "x".repeat(80);
        for i in 0..700 {
            std::fs::write(base.join(format!("long-{i:04}-{pad}.txt")), b"").unwrap();
        }
        let fs = WindowsFs::new();
        let (entries, used_fast) = fs.read_dir_entries_impl(&base).unwrap();
        assert!(used_fast, "large NTFS directory must use fast path");
        assert_eq!(entries.len(), 700);
        let mut names: Vec<String> = entries
            .iter()
            .map(|e| {
                Path::new(&e.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 700, "no duplicate or missing entries");
        // Spot-check identity compatibility with slow metadata on first/last.
        for idx in [0usize, 699usize] {
            let e = &entries[idx];
            let m = fs.metadata(Path::new(&e.path)).unwrap();
            assert_eq!(e.dev, m.dev);
            assert_eq!(e.ino, m.ino);
            assert_eq!(e.last_write_time, m.last_write_time);
            assert_eq!(e.size, m.size);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}