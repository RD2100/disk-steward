//! Pure Windows path parsing, case-insensitive comparison keys, and
//! containment helpers. No filesystem access happens in this module.

use crate::error::{CoreError, CoreResult};

/// Validate and normalize an absolute Windows drive path.
///
/// Mirrors the Python prototype's `parse_abs_path`: relative paths, UNC,
/// device paths, drive roots, wildcards, NUL, and `..` are rejected with a
/// Usage error (exit code 2). The returned path uses backslashes and keeps the
/// caller's drive-letter case.
pub fn parse_abs_path(raw: &str) -> CoreResult<String> {
    if raw.trim().is_empty() {
        return Err(CoreError::usage("path is empty"));
    }
    if raw.contains('\0') {
        return Err(CoreError::usage("path contains NUL"));
    }
    let p = raw.trim();
    let low = p.to_ascii_lowercase();
    if low.starts_with("\\\\?\\")
        || low.starts_with("\\\\.\\")
        || low.starts_with("//?/")
        || low.starts_with("//./")
    {
        return Err(CoreError::usage("device path is refused"));
    }
    if p.starts_with("\\\\") || p.starts_with("//") {
        return Err(CoreError::usage("UNC path is refused"));
    }
    if p.contains('*') || p.contains('?') {
        return Err(CoreError::usage("wildcard is refused"));
    }
    let bytes = p.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(CoreError::usage("path must be an absolute drive path"));
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return Err(CoreError::usage("drive-relative path is refused"));
    }
    let drive = &p[..2];
    let rest = &p[2..];
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split(|c| c == '\\' || c == '/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(CoreError::usage("parent traversal '..' is refused"));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(CoreError::usage("drive root is refused"));
    }
    Ok(format!("{}\\{}", drive, parts.join("\\")))
}

/// Case-insensitive normalized key for all path comparisons.
pub fn norm_key(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetLongPathNameW(
        lpszShortPath: *const u16,
        lpszLongPath: *mut u16,
        cchBuffer: u32,
    ) -> u32;
}

#[cfg(windows)]
fn query_long_path(path: &str) -> std::io::Result<Option<String>> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cap: usize = 260;
    loop {
        let mut buf = vec![0u16; cap];
        let n = unsafe {
            GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), cap as u32)
        };
        if n == 0 {
            let err = std::io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            // ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3): this
            // component does not exist; caller may expand an existing ancestor.
            if code == 2 || code == 3 {
                return Ok(None);
            }
            return Err(err);
        }
        let n = n as usize;
        if n < cap {
            buf.truncate(n);
            return Ok(Some(String::from_utf16_lossy(&buf)));
        }
        cap = n.saturating_add(1);
    }
}

/// Expand 8.3 short-name components using the nearest existing ancestor.
/// Only not-found errors fall back to the lexical path; other Win32 errors
/// (access denied, invalid name, buffer failure, ...) are returned so
/// protection checks fail closed instead of comparing uncanonicalized strings.
#[cfg(windows)]
fn resolve_long_path(path: &str) -> std::io::Result<String> {
    let mut current = path.trim_end_matches('\\').to_string();
    if current.ends_with(':') {
        current.push('\\');
    }
    let mut suffix: Vec<String> = Vec::new();
    loop {
        match query_long_path(&current)? {
            Some(long) => {
                let mut out = long.trim_end_matches('\\').to_string();
                for seg in suffix.iter().rev() {
                    if !out.ends_with('\\') {
                        out.push('\\');
                    }
                    out.push_str(seg);
                }
                if out.len() == 2 && out.ends_with(':') {
                    out.push('\\');
                }
                return Ok(out);
            }
            None => {
                if current.len() <= 3 {
                    // Even the drive root is not found (e.g. drive absent):
                    // there is no existing short-name alias to resolve.
                    return Ok(path.to_string());
                }
                let Some(idx) = current.rfind('\\') else {
                    return Ok(path.to_string());
                };
                if idx < 2 {
                    return Ok(path.to_string());
                }
                suffix.push(current[idx + 1..].to_string());
                current.truncate(idx);
                if current.len() == 2 && current.ends_with(':') {
                    current.push('\\');
                }
            }
        }
    }
}

/// Canonical comparison key. On Windows this expands existing 8.3 short-name
/// components via `GetLongPathNameW` before the case-insensitive lexical key.
/// API failures on existing paths return an error (fail-closed).
pub fn canonical_key(path: &str) -> CoreResult<String> {
    #[cfg(windows)]
    {
        match resolve_long_path(path) {
            Ok(long) => Ok(norm_key(&long)),
            Err(e) => Err(CoreError::safety(format!(
                "cannot canonicalize path for comparison '{path}': {e}"
            ))),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(norm_key(path))
    }
}

#[cfg(all(test, windows))]
#[link(name = "kernel32")]
extern "system" {
    fn GetShortPathNameW(
        lpszLongPath: *const u16,
        lpszShortPath: *mut u16,
        cchBuffer: u32,
    ) -> u32;
}

#[cfg(all(test, windows))]
pub(crate) fn short_path_for_test(path: &str) -> String {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cap: usize = 260;
    loop {
        let mut buf = vec![0u16; cap];
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), cap as u32) };
        if n == 0 {
            return path.to_string();
        }
        let n = n as usize;
        if n < cap {
            buf.truncate(n);
            return String::from_utf16_lossy(&buf);
        }
        cap = n.saturating_add(1);
    }
}

/// True when `child_key` equals `parent_key` or is inside it.
pub fn is_within(child_key: &str, parent_key: &str) -> bool {
    if child_key == parent_key {
        return true;
    }
    let trimmed = parent_key.trim_end_matches('\\');
    let prefix = format!("{trimmed}\\");
    child_key.starts_with(&prefix)
}

/// Lowercase path components without empty segments.
pub fn components(key: &str) -> Vec<String> {
    key.split('\\')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .collect()
}

/// Final path component (keeps original case).
pub fn basename(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// Number of path components, used to order parent-before-child candidates.
pub fn depth(key: &str) -> usize {
    key.split('\\').filter(|s| !s.is_empty()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_drive_paths() {
        assert_eq!(parse_abs_path(r"D:\work\cache").unwrap(), r"D:\work\cache");
        assert_eq!(parse_abs_path("  d:/a//b/./c  ").unwrap(), r"d:\a\b\c");
        assert_eq!(parse_abs_path(r"D:\中文 目录").unwrap(), r"D:\中文 目录");
    }

    #[test]
    fn rejects_invalid_paths_as_usage() {
        for raw in [
            "",
            r"relative\path",
            r"\\server\share\x",
            r"\\?\D:\foo",
            r"\\.\PHYSICALDRIVE0",
            r"D:\\",
            r"D:\foo*",
            r"D:\foo?",
            r"D:\foo\..\bar",
            "D:\\a\0b",
        ] {
            let err = parse_abs_path(raw).unwrap_err();
            assert_eq!(err.code(), 2, "raw={raw}");
        }
    }

    #[test]
    fn containment_is_case_insensitive_and_segment_aware() {
        assert!(is_within("c:\\a\\b", "c:\\a"));
        assert!(is_within("c:\\a", "c:\\a"));
        assert!(!is_within("c:\\ab", "c:\\a"));
        assert!(is_within("c:\\a\\b", "c:\\"));
        assert!(!is_within("c:\\a", "c:\\a\\b"));
        assert_eq!(norm_key(r"C:\Users\X"), r"c:\users\x");
        assert_eq!(components("C:\\A\\B"), vec!["c:", "a", "b"]);
        assert_eq!(basename(r"C:\A\b.txt"), "b.txt");
    }

    #[cfg(windows)]
    #[test]
    fn canonical_key_expands_short_and_long_aliases() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "ds-rs-path-{}-{stamp}",
            std::process::id()
        ));
        let long_dir = base.join("protected-long-directory").join("sub");
        fs::create_dir_all(&long_dir).unwrap();
        let long_s = long_dir.to_string_lossy().to_string();
        let short_s = short_path_for_test(&long_s);
        assert_eq!(
            canonical_key(&long_s).unwrap(),
            canonical_key(&short_s).unwrap()
        );
        let _ = fs::remove_dir_all(&base);
    }
}