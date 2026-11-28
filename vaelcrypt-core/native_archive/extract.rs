#[cfg(test)]
use {super::error::ArchiveError, std::io::Read, std::path::Path};

#[path = "extract_linux.rs"]
mod linux;
pub(super) use linux::Destination;

/// Options for [`Destination::extract`].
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

/// Exercise the raw compressed TAR decoder without going through age.
#[cfg(test)]
pub(super) fn extract<R: Read>(
    reader: R,
    dest: &Path,
    options: &ExtractOptions,
    check_deadline: impl Fn() -> Result<(), ArchiveError>,
) -> Result<ExtractSummary, ArchiveError> {
    Destination::open(dest)?.extract(
        reader,
        options,
        &mut crate::progress::Progress::new(None),
        check_deadline,
    )
}
