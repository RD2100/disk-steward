//! Windows filesystem implementation. Uses `std::fs::symlink_metadata` (does
//! not follow reparse points) plus minimal Win32 FFI for Python-compatible
//! 64-bit volume serial (dev) and 128-bit file id (ino uses low 64 bits).

use super::win_enum::{
    enumerate_dir_with, volume_supports_fast_path, EnumFailure, Win32DirSyscalls,
};
use super::{default_read_dir_entries, DirEntryInfo, EntryMeta, FsError, FsProbe};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ID_INFO_CLASS: u32 = 18;
const FILE_STANDARD_INFO_CLASS: u32 = 1;
const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;

#[repr(C)]
struct FileIdInfo {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

#[repr(C)]
struct FileStandardInfo {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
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
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsFs;

impl WindowsFs {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn wide_path(path: &Path) -> Result<Vec<u16>, FsError> {
    let text = path.to_string_lossy();
    let adjusted = if text.len() >= 240 && !text.starts_with(r"\\?\") {
        format!(r"\\?\{}", text)
    } else {
        text.to_string()
    };
    let mut wide: Vec<u16> = std::ffi::OsStr::new(&adjusted).encode_wide().collect();
    wide.push(0);
    Ok(wide)
}

/// Query FILE_ID_INFO and FILE_STANDARD_INFO without following reparse
/// points. Returns (volume_serial_number, low64_file_id, number_of_links).
fn query_file_id(path: &Path) -> Result<(u64, u64, u32), String> {
    let wide = wide_path(path).map_err(|e| e.to_string())?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateFileW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut info = FileIdInfo {
        volume_serial_number: 0,
        file_id: [0u8; 16],
    };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_ID_INFO_CLASS,
            &mut info as *mut FileIdInfo as *mut c_void,
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    let mut call_error = if ok == 0 {
        Some(format!(
            "GetFileInformationByHandleEx(FileIdInfo) failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        None
    };
    let mut standard = FileStandardInfo {
        allocation_size: 0,
        end_of_file: 0,
        number_of_links: 0,
        delete_pending: 0,
        directory: 0,
    };
    if call_error.is_none() {
        let ok_std = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_STANDARD_INFO_CLASS,
                &mut standard as *mut FileStandardInfo as *mut c_void,
                std::mem::size_of::<FileStandardInfo>() as u32,
            )
        };
        if ok_std == 0 {
            call_error = Some(format!(
                "GetFileInformationByHandleEx(FileStandardInfo) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    unsafe {
        CloseHandle(handle);
    }
    if let Some(err) = call_error {
        return Err(err);
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&info.file_id[..8]);
    Ok((
        info.volume_serial_number,
        u64::from_le_bytes(low),
        standard.number_of_links,
    ))
}

impl FsProbe for WindowsFs {
    fn metadata(&self, path: &Path) -> Result<EntryMeta, FsError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| FsError::new(e.to_string()))?;
        let attrs = meta.file_attributes();
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.file_type().is_symlink();
        let is_dir = meta.file_type().is_dir();
        let is_file = meta.file_type().is_file();
        let mut dev = 0u64;
        let mut ino = 0u64;
        let mut link_count = 0u32;
        let mut identity_error = None;
        if !is_reparse {
            match query_file_id(path) {
                Ok((d, i, links)) => {
                    dev = d;
                    ino = i;
                    link_count = links;
                }
                Err(e) => identity_error = Some(e),
            }
        }
        Ok(EntryMeta {
            is_dir,
            is_file,
            is_reparse,
            size: meta.file_size(),
            last_write_time: meta.last_write_time(),
            dev,
            ino,
            link_count,
            identity_error,
        })
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, FsError> {
        let mut entries = Vec::new();
        let iter = std::fs::read_dir(path).map_err(|e| FsError::new(e.to_string()))?;
        for item in iter {
            let entry = item.map_err(|e| FsError::new(e.to_string()))?;
            entries.push(entry.path());
        }
        Ok(entries)
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryInfo>, FsError> {
        let (entries, _used_fast_path) = self.read_dir_entries_impl(path)?;
        Ok(entries)
    }
}

impl WindowsFs {
    /// Returns `(entries, used_fast_path)`. Tests call this directly to prove
    /// the NTFS fast path really ran rather than the portable fallback.
    pub(crate) fn read_dir_entries_impl(
        &self,
        path: &Path,
    ) -> Result<(Vec<DirEntryInfo>, bool), FsError> {
        if volume_supports_fast_path(path) {
            match enumerate_dir_with(&Win32DirSyscalls, path) {
                Ok(entries) => return Ok((entries, true)),
                Err(EnumFailure::Fallback(_)) => {}
                Err(EnumFailure::Io(msg)) => return Err(FsError::new(msg)),
            }
        }
        let entries = default_read_dir_entries(self, path)?;
        Ok((entries, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_file_id_returns_nonzero_values_for_a_real_file() {
        let exe = std::env::current_exe().unwrap();
        let m = WindowsFs::new().metadata(&exe).unwrap();
        assert!(!m.is_reparse);
        assert!(m.identity_error.is_none());
        assert_ne!(m.dev, 0);
        assert_ne!(m.ino, 0);
        assert!(m.link_count >= 1);
    }
}