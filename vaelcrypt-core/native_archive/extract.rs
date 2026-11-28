use std::io::Read;
use std::path::Path;

use super::error::ArchiveError;

#[path = "extract_linux.rs"]
mod linux;

/// Options for [`extract`].
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// Maximum number of explicit file and directory entries.
    pub max_entries: usize,
    /// Maximum number of directories created, including implicit parent directories.
    pub max_directories: usize,
    /// Maximum sum of regular-file payload bytes.
    pub max_total_bytes: u64,
    /// Maximum bytes spent on tar headers, extension payloads, padding, and termination.
    pub max_metadata_bytes: u64,
    /// Maximum size of one GNU long-name or PAX extension payload.
    pub max_extension_bytes: u64,
    /// Maximum path length in bytes before and after normalization.
    pub max_path_bytes: usize,
    /// Maximum number of path components.
    pub max_path_depth: usize,
    /// Maximum zstd back-reference window, as a log2 distance. 23 is 8 MiB.
    pub max_window_log: u32,
    /// Maximum zero padding accepted after the tar terminator.
    pub max_trailer_bytes: u64,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_entries: super::MAX_ENTRIES,
            max_directories: super::MAX_ENTRIES,
            max_total_bytes: super::MAX_FILE_BYTES,
            max_metadata_bytes: 32 * 1024 * 1024,
            max_extension_bytes: 16 * 1024,
            max_path_bytes: super::MAX_PATH_BYTES,
            max_path_depth: super::MAX_PATH_DEPTH,
            max_window_log: 23,
            max_trailer_bytes: 64 * 1024,
        }
    }
}

/// What a completed extraction wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractSummary {
    pub entries: u64,
    pub files: u64,
    pub directories: u64,
    pub bytes: u64,
}

/// Extract a zstd-compressed tar archive into a **new** destination directory.
///
/// This is intentionally a staging operation, not an in-place unpack:
///
/// - `dest` must satisfy the ancestor and private-parent guard in [`crate::extract_archive`].
/// - Entries are written beneath an owner-only staging directory using `openat`/`mkdirat`
///   with `O_NOFOLLOW`. Files are `0600`, directories `0700`; archive-selected permissions,
///   ownership, mtime, ACLs, and xattrs are not applied.
/// - The zstd frame, tar terminator, trailing zero padding, and the underlying reader are all
///   consumed and checked before the staging directory is published. For an age stream, that
///   final read is what makes age authenticate its last chunk. No destination is published on
///   any late failure.
/// - Publication is `renameat2(RENAME_NOREPLACE)`; an existing destination is never replaced.
///
/// The destination filesystem must support `renameat2` with `RENAME_NOREPLACE`.
///
/// # Errors
///
/// Returns [`ArchiveError::UnsafePath`] for traversal or non-portable names,
/// [`ArchiveError::UnsupportedEntry`] for links and special files,
/// [`ArchiveError::OutputExists`] when the destination already exists,
/// [`ArchiveError::UnsafeDestination`] for a non-private or symlinked destination parent,
/// [`ArchiveError::LimitExceeded`] when metadata, path, entry, directory, window, trailer, or
/// payload budgets are exceeded, [`ArchiveError::Malformed`] for tar/zstd truncation or
/// terminator violations, and [`ArchiveError::Io`] for filesystem or stream failures.
pub fn extract<R: Read>(
    reader: R,
    dest: &Path,
    options: &ExtractOptions,
    check_deadline: impl Fn() -> Result<(), ArchiveError>,
) -> Result<ExtractSummary, ArchiveError> {
    linux::extract(reader, dest, options, check_deadline)
}
