//! The raw TAR+zstd codec is private; only age-wrapped archive operations are exposed.

#![forbid(unsafe_code)]

mod error;
#[cfg(target_os = "linux")]
mod extract;
mod pack;
mod path;
#[cfg(all(target_os = "linux", test))]
mod tests;

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::{Credentials, Encryption, Error, Result};
use error::ArchiveError;

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 8192;
const MAX_PATH_BYTES: usize = 1024;
const MAX_PATH_DEPTH: usize = 24;

/// Seals regular files and directory trees (including empty folders) in binary
/// age v1 over a single Zstandard-compressed TAR. Each root keeps its basename.
/// Rejects links, special files, unsafe or colliding names, and budget overruns.
/// Inputs and the output directory must be trusted and stable during the call.
/// The output must not be inside a selected tree, including via mount aliases.
/// Publishes a new file only after finalizing age; existing output is never
/// replaced. A crash can leave a temporary ciphertext file, not a plaintext archive.
pub fn create_archive(inputs: &[PathBuf], destination: &Path, mode: Encryption<'_>) -> Result<()> {
    if inputs.is_empty() {
        return Err(Error::ArchiveEntry);
    }
    if inputs.len() > MAX_ENTRIES {
        return Err(Error::ArchiveLimit("too many inputs"));
    }
    let parent = destination.parent().ok_or(Error::ArchiveEntry)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize()?;
    // A trailing slash or `/.` would otherwise make the kernel follow a
    // symlink passed as the final input root despite O_NOFOLLOW.
    let inputs: Vec<PathBuf> = inputs
        .iter()
        .map(|path| path.components().collect())
        .collect();
    for input in &inputs {
        if input.symlink_metadata()?.is_dir() && parent.starts_with(input.canonicalize()?) {
            return Err(Error::ArchiveDestination(
                "output is inside a selected tree",
            ));
        }
    }
    crate::write_new_ciphertext_file(destination, |output| {
        let staging = output.metadata()?;
        crate::crypto::encrypt_with(output, mode, false, |output| {
            pack::pack(output, &inputs, Some(&staging))
                .map_err(|error| archive_error(error, false))?;
            Ok(())
        })
    })
}

/// Extracts binary age v1 wrapping one Zstandard-compressed TAR into a
/// nonexistent directory. No destination is published until both archive
/// framing and age authenticate through EOF. This does not verify the sender.
///
/// Linux only: the immediate parent must be user-owned and owner-only. Every
/// ancestor from `/` must be root- or user-owned, not writable by group/other,
/// on an approved local filesystem, and not a symlink. Use an administrator-
/// trusted mount namespace/backing storage; same-UID actors and administrators
/// are outside the boundary. This is not for arbitrary destination directories.
/// Creation policy (including the umask) must allow new directories mode 0700.
/// Destination and initial vacancy are checked before reading or unlocking input.
///
/// One extraction per process. Bounded input, payload, metadata, paths, nodes
/// and decompressor memory; the 30-minute cooperative deadline cannot interrupt
/// a blocked reader, syscall, or unlock. Passphrase unlock can use about 512 MiB.
/// Writes private staging files on disk.
/// Publication is atomic and no-replace, not crash-durable; a crash or failed
/// cleanup can leave owner-only plaintext staging behind. [`Error::ArchiveCleanup`]
/// reports a detected cleanup failure alongside the primary error.
#[cfg(target_os = "linux")]
pub fn extract_archive(
    mut input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
) -> Result<()> {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    static EXTRACTION: Mutex<()> = Mutex::new(());
    let _slot = EXTRACTION
        .try_lock()
        .map_err(|_| Error::ArchiveLimit("another extraction is active in this process"))?;
    let deadline = Instant::now() + Duration::from_secs(30 * 60);
    let destination =
        extract::Destination::open(destination).map_err(|error| archive_error(error, true))?;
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
    let result = crate::crypto::with_decrypted(&mut budget, mode, |reader| {
        destination
            .extract(reader, &extract::ExtractOptions::default(), || {
                if Instant::now() >= deadline {
                    Err(ArchiveError::LimitExceeded("extraction deadline elapsed"))
                } else {
                    Ok(())
                }
            })
            .map_err(|error| archive_error(error, true))?;
        Ok(())
    });
    if budget.exceeded {
        let limit = Error::ArchiveLimit("ciphertext byte budget or extraction deadline exceeded");
        match result {
            Err(Error::ArchiveCleanup { cleanup, .. }) => Err(Error::ArchiveCleanup {
                primary: Box::new(limit),
                cleanup,
            }),
            _ => Err(limit),
        }
    } else {
        result
    }
}

/// Fails closed without reading the input. See the Linux implementation for
/// the extraction and destination contracts.
#[cfg(not(target_os = "linux"))]
pub fn extract_archive(
    _input: impl Read,
    _destination: &Path,
    _mode: Credentials<'_>,
) -> Result<()> {
    Err(Error::ArchiveUnsupported(
        "secure directory extraction requires Linux",
    ))
}

fn archive_error(error: ArchiveError, extracting: bool) -> Error {
    match error {
        ArchiveError::Io(error) if !extracting => Error::Io(error),
        ArchiveError::Io(_) => Error::ArchiveStream,
        #[cfg(target_os = "linux")]
        ArchiveError::DestinationIo(error) => Error::ArchiveDestinationIo(error),
        #[cfg(target_os = "linux")]
        ArchiveError::DirectoryPermissions => Error::ArchiveDirectoryPermissions,
        #[cfg(target_os = "linux")]
        ArchiveError::Cleanup { primary, cleanup } => Error::ArchiveCleanup {
            primary: Box::new(archive_error(*primary, extracting)),
            cleanup,
        },
        #[cfg(unix)]
        ArchiveError::StagingInInput => Error::ArchiveDestination(
            "ciphertext staging is reachable from a selected tree; avoid mount aliases",
        ),
        #[cfg(target_os = "linux")]
        ArchiveError::Malformed { .. } => Error::ArchiveStream,
        ArchiveError::LimitExceeded(reason) => Error::ArchiveLimit(reason),
        #[cfg(target_os = "linux")]
        ArchiveError::OutputExists { .. } => Error::OutputExists,
        #[cfg(target_os = "linux")]
        ArchiveError::UnsafeDestination { reason, .. } => Error::ArchiveDestination(reason),
        #[cfg(target_os = "linux")]
        ArchiveError::UnsupportedPlatform(reason) => Error::ArchiveUnsupported(reason),
        _ => Error::ArchiveEntry,
    }
}

#[cfg(target_os = "linux")]
struct InputBudget<R> {
    input: R,
    remaining: u64,
    deadline: std::time::Instant,
    exceeded: bool,
}

#[cfg(target_os = "linux")]
impl<R: Read> Read for InputBudget<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};
        if buffer.is_empty() {
            return Ok(0);
        }
        if std::time::Instant::now() >= self.deadline {
            self.exceeded = true;
            return Err(Error::from(ErrorKind::TimedOut));
        }
        if self.remaining == 0 {
            // Do not substitute synthetic EOF for the actual age stream EOF.
            return match self.input.read(&mut [0])? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(Error::from(ErrorKind::InvalidData))
                }
            };
        }
        let len = self.remaining.min(buffer.len() as u64) as usize;
        let read = self.input.read(&mut buffer[..len])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}
