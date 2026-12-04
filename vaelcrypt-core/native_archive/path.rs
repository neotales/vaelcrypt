use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use super::error::ArchiveError;

/// Validate one path component for a cross-platform archive.
///
/// Returns a human-readable reason when rejected. The stricter-than-POSIX rules (no `\`,
/// `:`, Windows device names, or trailing dots/spaces) are deliberate: an archive that
/// cannot be extracted on Windows is not a portable archive.
pub(crate) fn check_component(part: &str) -> Result<(), &'static str> {
    if part.is_empty() {
        return Err("empty path component");
    }
    if part.len() > 255 {
        return Err("path component exceeds 255 bytes");
    }
    if part == "." || part == ".." {
        return Err("relative path component");
    }
    if part.contains(['/', '\\']) {
        return Err("path separator in component");
    }
    if part.contains(':') {
        return Err("colon in path component");
    }
    if part.chars().any(char::is_control) {
        return Err("control character in path component");
    }
    if part.contains(['<', '>', '"', '|', '?', '*']) {
        return Err("character not portable to Windows");
    }
    if part.ends_with([' ', '.']) {
        return Err("trailing space or dot is not portable to Windows");
    }
    if is_windows_reserved(part) {
        return Err("Windows reserved device name");
    }
    Ok(())
}

/// Check a full `/`-separated archive path.
///
/// Rejects absolute paths, `..`, empty components, backslashes, drive/ADS colons, non-UTF-8
/// names, and names that Windows cannot represent. Dot components are normalized
/// away; `tar -C dir .` can emit `./name` entries.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub(crate) fn validate_archive_path(bytes: &[u8]) -> Result<PathBuf, ArchiveError> {
    let escaped = escape_bytes(bytes);
    let path = std::str::from_utf8(bytes).map_err(|_| ArchiveError::UnsafePath {
        path: escaped.clone(),
        reason: "not valid UTF-8",
    })?;

    let unsafe_path = |reason| ArchiveError::UnsafePath {
        path: escaped.clone(),
        reason,
    };

    if path.is_empty() {
        return Err(unsafe_path("empty path"));
    }
    if path.starts_with('/') {
        return Err(unsafe_path("absolute path"));
    }
    if path.contains('\\') {
        return Err(unsafe_path(
            "backslash is treated as a separator on Windows",
        ));
    }
    if path.contains('\0') {
        return Err(unsafe_path("NUL byte in path"));
    }

    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(unsafe_path("empty path"));
    }

    let mut out = PathBuf::new();
    for part in trimmed.split('/') {
        if part.is_empty() {
            return Err(unsafe_path("empty path component"));
        }
        if part == "." {
            continue;
        }
        if part == ".." {
            return Err(unsafe_path("parent directory component"));
        }
        check_component(part).map_err(unsafe_path)?;
        out.push(part);
    }

    if out.as_os_str().is_empty() {
        return Err(unsafe_path("empty path"));
    }
    Ok(out)
}

/// Approximate the collision key a case-insensitive, normalization-aware filesystem would use.
///
/// This is NFC plus Unicode lowercasing. It is not a full Windows/macOS collation implementation,
/// but it catches the obvious case-only and NFC/NFD aliases.
pub(crate) fn collision_key(path: &Path) -> String {
    path.to_string_lossy()
        .nfc()
        .flat_map(char::to_lowercase)
        .collect()
}

/// Render untrusted archive path bytes without terminal control characters in diagnostics.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub(crate) fn escape_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).escape_debug().to_string()
}

/// Validate an input name before putting it in an archive.
pub(crate) fn check_input_component(part: &str) -> Result<(), ArchiveError> {
    check_component(part).map_err(|reason| ArchiveError::UnsupportedInput {
        path: PathBuf::from(part),
        reason,
    })
}

fn is_windows_reserved(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end_matches(' ')
        .to_ascii_uppercase();

    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(
            &stem[3..],
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
}

/// Return the last component of a filesystem path as a validated UTF-8 archive name.
pub(crate) fn root_name(path: &Path) -> Result<String, ArchiveError> {
    let name = path
        .file_name()
        .map(|name| name.to_owned())
        .or_else(|| {
            // `.` has no final component in the lexical path; use the resolved directory name.
            std::fs::canonicalize(path)
                .ok()
                .and_then(|path| path.file_name().map(|name| name.to_owned()))
        })
        .ok_or_else(|| ArchiveError::UnsupportedInput {
            path: path.to_path_buf(),
            reason: "path has no final component to use as an archive name",
        })?;

    let name = name
        .to_str()
        .ok_or_else(|| ArchiveError::UnsupportedInput {
            path: path.to_path_buf(),
            reason: "file name is not valid UTF-8",
        })?;
    check_input_component(name)?;
    Ok(name.to_owned())
}
