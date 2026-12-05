//! The raw TAR+zstd codec is private; only age-wrapped archive operations are exposed.

#![forbid(unsafe_code)]

mod error;
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
mod extract;
mod pack;
pub(crate) mod path;
#[cfg(all(target_os = "linux", test))]
mod tests;

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::{
    Credentials, Encryption, Error, ProgressEvent, Publication, Result, progress::Progress,
};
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
    create_archive_with_progress(inputs, destination, mode, None)
}

/// Stream an age-wrapped TAR to an already verified ciphertext target.
/// A selected directory may not contain the held output parent or stage.
/// Windows verified publication currently accepts only regular-file inputs.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub fn create_archive_to(
    inputs: &[PathBuf],
    target: crate::VerifiedCiphertextTarget<'_>,
    mode: Encryption<'_>,
) -> Result<Publication> {
    if inputs.is_empty() || inputs.len() > MAX_ENTRIES {
        return Err(Error::ArchiveLimit("invalid input count"));
    }
    let inputs: Vec<PathBuf> = inputs
        .iter()
        .map(|path| path.components().collect())
        .collect();
    for path in &inputs {
        if path.symlink_metadata()?.is_dir() {
            #[cfg(windows)]
            return Err(Error::ArchiveUnsupported(
                "verified Windows TAR currently accepts only regular-file inputs",
            ));
            #[cfg(unix)]
            {
                let dir = pack::open_input_dir(path).map_err(archive_error)?;
                if target.contains_directory(&dir.into())? {
                    return Err(Error::ArchiveDestination(
                        "output is inside a selected tree",
                    ));
                }
            }
        }
    }
    #[cfg(unix)]
    let parent = target.parent_metadata()?;
    let mut progress = Progress::new(None);
    target.seal(|output| {
        #[cfg(unix)]
        let staging = output.metadata()?;
        #[cfg(windows)]
        let staging = crate::windows_file_identity(output)?;
        let checks = pack::InputChecks {
            #[cfg(unix)]
            staging: Some(&staging),
            #[cfg(unix)]
            forbidden_parent: Some(&parent),
            #[cfg(windows)]
            verified_stage: Some(&staging),
        };
        crate::crypto::encrypt_with(output, mode, false, &mut progress, |output, progress| {
            pack::pack_checked(output, &inputs, &checks, progress).map_err(archive_error)?;
            Ok(())
        })
    })
}

/// Like [`create_archive`], optionally reporting phases and cumulative member
/// bytes read during the single traversal. The observer is synchronous.
pub fn create_archive_with_progress(
    inputs: &[PathBuf],
    destination: &Path,
    mode: Encryption<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    progress.phase(ProgressEvent::Preparing);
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
        crate::crypto::encrypt_with(output, mode, false, &mut progress, |output, progress| {
            pack::pack(output, &inputs, Some(&staging), progress).map_err(archive_error)?;
            Ok(())
        })
    })
}

/// Extracts binary age v1 wrapping one Zstandard-compressed TAR into a
/// nonexistent directory. No destination is published until both archive
/// framing and age authenticate through EOF. This does not verify the sender.
///
/// See [`crate::ARCHIVE_OUTPUT_AVAILABLE`] for build support. The immediate
/// parent must be private, under trusted local ancestry without links or
/// untrusted mutation rights. Keep that path stable throughout the call; a
/// same-user or privileged actor or untrusted backing store is outside the
/// boundary. On Unix the umask must allow new directories mode 0700.
/// Destination and initial vacancy are checked before reading or unlocking input.
///
/// One extraction per process. Bounded input, payload, metadata, paths, nodes
/// and decompressor memory; the 30-minute cooperative deadline cannot interrupt
/// a blocked reader, syscall, or unlock. Passphrase unlock can use about 512 MiB.
/// Writes private staging files on disk.
/// Publication is atomic and no-replace, not a power-loss guarantee.
/// Both [`Publication`] states mean the directory was committed. In
/// [`Publication::DurabilityUnconfirmed`], verify the requested output without
/// retrying. An error means this call did not publish. [`Error::ArchiveCleanup`]
/// means private plaintext staging may remain; check the original parent once
/// no extraction is running. A crash can also leave staging behind.
///
/// ```
/// use std::{io::Read, path::Path};
/// use vaelcrypt_core::{Credentials, Error, Publication, extract_archive};
///
/// fn restore(input: impl Read, output: &Path, credentials: Credentials<'_>) -> vaelcrypt_core::Result<()> {
///     match extract_archive(input, output, credentials) {
///         Ok(Publication::Synced) => Ok(()),
///         Ok(Publication::DurabilityUnconfirmed) => {
///             // Present this warning without treating publication as failed.
///             use std::io::Write;
///             let _ = writeln!(std::io::stderr().lock(), "Output published. Verify it; do not retry.");
///             Ok(())
///         }
///         Err(error @ Error::ArchiveCleanup { .. }) => {
///             // Show the original output parent in the caller's recovery UI.
///             Err(error)
///         }
///         Err(error) => Err(error), // Pre-publication failure.
///     }
/// }
/// ```
pub fn extract_archive(
    input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
) -> Result<Publication> {
    extract_archive_with_progress(input, destination, mode, None)
}

/// Like [`extract_archive`], optionally reporting phases and cumulative member
/// bytes written to private staging, not bytes published. The observer is
/// synchronous. Unsupported builds fail before reading, unlocking, or
/// calling the observer.
pub fn extract_archive_with_progress(
    input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<Publication> {
    extract_checked_archive(input, destination, mode, observer, &|_| Ok(()))
}

/// Extract with a check on the actual retained output ancestry before staging
/// and again before commit. All normal private extraction restrictions apply.
pub fn extract_checked_archive(
    input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
    check: &dyn Fn(&[std::fs::File]) -> Result<()>,
) -> Result<Publication> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        extract::checked(
            input,
            destination,
            mode,
            &mut Progress::new(observer),
            check,
        )
    }
    #[cfg(not(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    )))]
    {
        let _ = (input, destination, mode, observer, check);
        Err(Error::ArchiveUnsupported(
            "directory extraction is disabled in this build",
        ))
    }
}

fn archive_error(error: ArchiveError) -> Error {
    match error {
        ArchiveError::Io(error) => Error::Io(error),
        #[cfg(any(unix, all(windows, feature = "experimental-library-output")))]
        ArchiveError::StagingInInput => Error::ArchiveDestination(
            "ciphertext staging is reachable from a selected tree; avoid mount aliases",
        ),
        ArchiveError::LimitExceeded(reason) => Error::ArchiveLimit(reason),
        _ => Error::ArchiveEntry,
    }
}
