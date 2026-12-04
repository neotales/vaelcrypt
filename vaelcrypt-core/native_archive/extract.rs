use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{Mutex, TryLockError},
    time::{Duration, Instant},
};

use super::error::ArchiveError;
use crate::{Credentials, Error, ProgressEvent, Publication, platform_tree, progress::Progress};

#[path = "parser.rs"]
mod parser;

/// Admit one extraction and authenticate the age stream through verified EOF.
pub(super) fn checked(
    mut input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
    progress: &mut Progress<'_>,
    check: &dyn Fn(&[File]) -> crate::Result<()>,
) -> crate::Result<Publication> {
    static EXTRACTION: Mutex<()> = Mutex::new(());
    let _slot = match EXTRACTION.try_lock() {
        Ok(slot) => slot,
        Err(TryLockError::WouldBlock) => {
            return Err(Error::ArchiveLimit(
                "another extraction is active in this process",
            ));
        }
        // No shared data can be left inconsistent; this mutex is only a slot.
        Err(TryLockError::Poisoned(error)) => {
            EXTRACTION.clear_poison();
            error.into_inner()
        }
    };
    let deadline = Instant::now() + Duration::from_secs(30 * 60);
    progress.phase(ProgressEvent::Preparing);
    let destination = Destination::open(destination).map_err(extract_error)?;
    let mut prefix = *b"age-encryption.org/v1\n";
    input
        .read_exact(&mut prefix)
        .map_err(|_| Error::ArchiveStream)?;
    if &prefix != b"age-encryption.org/v1\n" {
        return Err(Error::ArchiveStream);
    }
    let mut budget = InputBudget {
        input: prefix.as_slice().chain(input),
        remaining: 10 * 1024 * 1024 * 1024,
        deadline,
        exceeded: false,
    };
    let result = crate::crypto::with_decrypted(&mut budget, mode, progress, |reader, progress| {
        destination
            .extract(reader, &ExtractOptions::default(), progress, check, || {
                if Instant::now() >= deadline {
                    Err(ArchiveError::LimitExceeded("extraction deadline elapsed"))
                } else {
                    Ok(())
                }
            })
            .map(|(_, publication)| publication)
            .map_err(extract_error)
    });
    if budget.exceeded {
        let limit = Error::ArchiveLimit("ciphertext byte budget or extraction deadline exceeded");
        match result {
            Err(Error::ArchiveCleanup { cleanup, .. }) => Err(Error::ArchiveCleanup {
                primary: Box::new(limit),
                cleanup,
            }),
            Err(_) => Err(limit),
            // Once committed, never replace success with a precommit error.
            Ok(publication) => Ok(publication),
        }
    } else {
        result
    }
}

fn extract_error(error: ArchiveError) -> Error {
    match error {
        ArchiveError::Io(_) | ArchiveError::Malformed { .. } => Error::ArchiveStream,
        ArchiveError::DestinationIo(error) => Error::ArchiveDestinationIo(error),
        ArchiveError::Platform(error) => *error,
        ArchiveError::Cleanup { primary, cleanup } => Error::ArchiveCleanup {
            primary: Box::new(extract_error(*primary)),
            cleanup,
        },
        other => super::archive_error(other),
    }
}

struct InputBudget<R> {
    input: R,
    remaining: u64,
    deadline: Instant,
    exceeded: bool,
}

impl<R: Read> Read for InputBudget<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        use io::ErrorKind;
        if buffer.is_empty() {
            return Ok(0);
        }
        if Instant::now() >= self.deadline {
            self.exceeded = true;
            return Err(ErrorKind::TimedOut.into());
        }
        if self.remaining == 0 {
            // Do not substitute synthetic EOF for the actual age stream EOF.
            return match self.input.read(&mut [0])? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(ErrorKind::InvalidData.into())
                }
            };
        }
        let len = self.remaining.min(buffer.len() as u64) as usize;
        let read = self.input.read(&mut buffer[..len])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

// Exact EOF is the critical authentication boundary: exhausting the budget
// may only return EOF if the reader itself really has no more ciphertext.
#[test]
fn ciphertext_budget_does_not_forge_eof() {
    for (data, should_fail) in [(b"a".as_slice(), false), (b"ab".as_slice(), true)] {
        let mut reader = InputBudget {
            input: data,
            remaining: 1,
            deadline: Instant::now() + Duration::from_secs(60),
            exceeded: false,
        };
        let mut buffer = [0; 8];
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], b'a');
        let result = reader.read(&mut buffer);
        if should_fail {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(reader.exceeded);
        } else {
            assert_eq!(result.unwrap(), 0);
            assert!(!reader.exceeded);
        }
    }
}

/// A checked, vacant destination with its parent held open across unlock.
pub(super) struct Destination(platform_tree::Destination);

impl Destination {
    /// Validate the destination before consuming untrusted input.
    pub(super) fn open(path: &Path) -> Result<Self, ArchiveError> {
        Ok(Self(platform_tree::Destination::open_extraction(path)?))
    }

    /// Stage privately and publish only after framing and underlying EOF verification.
    pub(super) fn extract(
        self,
        reader: impl Read,
        options: &ExtractOptions,
        progress: &mut Progress<'_>,
        check: &dyn Fn(&[File]) -> crate::Result<()>,
        check_deadline: impl Fn() -> Result<(), ArchiveError>,
    ) -> Result<(ExtractSummary, Publication), ArchiveError> {
        check_deadline()?;
        self.0.transaction_checked(
            check,
            |stage| {
                let summary = parser::extract(reader, stage, options, progress, &check_deadline)?;
                stage.sync_descendants(&check_deadline)?;
                Ok(summary)
            },
            &check_deadline,
            |primary, cleanup| ArchiveError::Cleanup {
                primary: Box::new(primary),
                cleanup,
            },
        )
    }
}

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
#[cfg(all(test, target_os = "linux"))]
pub(super) fn extract<R: Read>(
    reader: R,
    dest: &Path,
    options: &ExtractOptions,
    check_deadline: impl Fn() -> Result<(), ArchiveError>,
) -> Result<ExtractSummary, ArchiveError> {
    let (summary, _) = Destination::open(dest)?.extract(
        reader,
        options,
        &mut crate::progress::Progress::new(None),
        &|_| Ok(()),
        check_deadline,
    )?;
    Ok(summary)
}
