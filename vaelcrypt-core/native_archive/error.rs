use std::io;
use std::path::PathBuf;

/// Internal diagnostics. The public boundary maps these to non-sensitive errors.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[cfg(target_os = "linux")]
    #[error("destination I/O error: {0}")]
    DestinationIo(#[source] io::Error),

    #[cfg(target_os = "linux")]
    #[error("creation policy denied owner access to staging directory")]
    DirectoryPermissions,

    #[cfg(target_os = "linux")]
    #[error("{primary}; staging cleanup failed ({})", cleanup.kind())]
    Cleanup {
        #[source]
        primary: Box<Self>,
        cleanup: io::Error,
    },

    #[cfg(unix)]
    #[error("ciphertext staging file is reachable from an input tree")]
    StagingInInput,

    #[cfg(target_os = "linux")]
    #[error("unsafe archive path `{path}`: {reason}")]
    UnsafePath { path: String, reason: &'static str },

    #[error("unsupported input `{path}`: {reason}")]
    UnsupportedInput { path: PathBuf, reason: &'static str },

    #[error("archive path `{path}` conflicts with an earlier entry")]
    PathConflict { path: String },

    #[cfg(target_os = "linux")]
    #[error("refusing to overwrite existing output `{path}`")]
    OutputExists { path: PathBuf },

    #[cfg(target_os = "linux")]
    #[error("unsafe destination `{path}`: {reason}")]
    UnsafeDestination { path: PathBuf, reason: &'static str },

    #[cfg(target_os = "linux")]
    #[error("secure extraction is not supported on this platform: {0}")]
    UnsupportedPlatform(&'static str),

    #[error("archive limit exceeded: {0}")]
    LimitExceeded(&'static str),

    #[cfg(target_os = "linux")]
    #[error("unsupported archive entry `{path}` of type {kind}")]
    UnsupportedEntry { path: String, kind: &'static str },

    #[cfg(target_os = "linux")]
    #[error("archive entry `{path}` is malformed: {reason}")]
    Malformed { path: String, reason: &'static str },

    #[error("at least one input path is required")]
    NoInputs,
}

#[cfg(all(test, target_os = "linux"))]
impl ArchiveError {
    /// Stable, greppable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::DestinationIo(_) => "destination_io",
            Self::DirectoryPermissions => "directory_permissions",
            Self::Cleanup { .. } => "cleanup",
            Self::StagingInInput => "staging_in_input",
            Self::UnsafePath { .. } => "unsafe_path",
            Self::UnsupportedInput { .. } => "unsupported_input",
            Self::PathConflict { .. } => "path_conflict",
            Self::OutputExists { .. } => "output_exists",
            Self::UnsafeDestination { .. } => "unsafe_destination",
            Self::UnsupportedPlatform(_) => "unsupported_platform",
            Self::LimitExceeded(_) => "limit_exceeded",
            Self::UnsupportedEntry { .. } => "unsupported_entry",
            Self::Malformed { .. } => "malformed_entry",
            Self::NoInputs => "no_inputs",
        }
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for ArchiveError {
    fn from(err: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(err))
    }
}
