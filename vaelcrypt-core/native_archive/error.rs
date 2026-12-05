use std::io;
use std::path::PathBuf;

/// Internal diagnostics. The public boundary maps these to non-sensitive errors.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error("destination I/O error: {0}")]
    DestinationIo(#[source] io::Error),

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error(transparent)]
    Platform(Box<crate::Error>),

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error("{primary}; staging cleanup failed ({})", cleanup.kind())]
    Cleanup {
        #[source]
        primary: Box<Self>,
        cleanup: io::Error,
    },

    #[cfg(any(unix, all(windows, feature = "experimental-library-output")))]
    #[error("ciphertext staging file is reachable from an input tree")]
    StagingInInput,

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error("unsafe archive path `{path}`: {reason}")]
    UnsafePath { path: String, reason: &'static str },

    #[error("unsupported input `{path}`: {reason}")]
    UnsupportedInput { path: PathBuf, reason: &'static str },

    #[error("archive path `{path}` conflicts with an earlier entry")]
    PathConflict { path: String },

    #[error("archive limit exceeded: {0}")]
    LimitExceeded(&'static str),

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error("unsupported archive entry `{path}` of type {kind}")]
    UnsupportedEntry { path: String, kind: &'static str },

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    #[error("archive entry `{path}` is malformed: {reason}")]
    Malformed { path: String, reason: &'static str },

    #[error("at least one input path is required")]
    NoInputs,
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
impl From<crate::Error> for ArchiveError {
    fn from(error: crate::Error) -> Self {
        Self::Platform(Box::new(error))
    }
}

#[cfg(all(test, target_os = "linux"))]
impl ArchiveError {
    /// Stable, greppable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::DestinationIo(_) => "destination_io",
            Self::Platform(error) => match error.as_ref() {
                crate::Error::OutputExists => "output_exists",
                crate::Error::ArchiveDestination(_) => "unsafe_destination",
                crate::Error::ArchiveDirectoryPermissions => "directory_permissions",
                crate::Error::ArchiveUnsupported(_) => "unsupported_platform",
                _ => "platform",
            },
            Self::Cleanup { .. } => "cleanup",
            Self::StagingInInput => "staging_in_input",
            Self::UnsafePath { .. } => "unsafe_path",
            Self::UnsupportedInput { .. } => "unsupported_input",
            Self::PathConflict { .. } => "path_conflict",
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
