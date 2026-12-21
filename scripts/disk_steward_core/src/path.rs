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
}