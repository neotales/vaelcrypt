//! Creation-only WinZip AES interoperability, independent of the native archive.

use crate::{Error, ProgressEvent, Publication, Recipient, Result};
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
mod write;

/// Delivery for an OS-generated ZIP password; the core does not save it as plaintext.
pub enum ZipPasswordDelivery<'a> {
    /// Normal mode: encrypt the password and whole-ZIP digest to 1–128 trusted age recipients.
    /// This binds ZIP bytes to the envelope, not to a sender.
    Recipients(&'a [Recipient]),
    /// Opt-in plaintext handoff to trusted caller code, invoked once after ZIP sync but before
    /// publication. A failed callback prevents publication; a successful callback does not
    /// guarantee publication. Linux only; the caller must not log or persist the password.
    PlaintextHandoff(&'a mut dyn FnMut(&str) -> io::Result<()>),
}

/// Publish a complete recipient ZIP pair to the retained ciphertext target.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub fn create_recipient_zip_to(
    inputs: &[PathBuf],
    target: crate::VerifiedCiphertextTarget<'_>,
    recipients: &[Recipient],
) -> Result<Publication> {
    let (destination, check) = target.into_tree();
    write::create_to(
        inputs,
        || Ok(destination),
        ZipPasswordDelivery::Recipients(recipients),
        &mut crate::progress::Progress::new(None),
        check.as_ref(),
        true,
    )
}

/// Legacy form of [`create_encrypted_zip_report`]. For compatibility, maps
/// [`Publication::DurabilityUnconfirmed`] to [`Error::ZipPublishedNotSynced`].
/// That error means the output was already committed; do not retry.
pub fn create_encrypted_zip(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
) -> Result<()> {
    create_encrypted_zip_with_progress(inputs, destination, delivery, None)
}

/// Like [`create_encrypted_zip`], with the observer of
/// [`create_encrypted_zip_report_with_progress`] and the same legacy error mapping.
pub fn create_encrypted_zip_with_progress(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    match create_encrypted_zip_report_with_progress(inputs, destination, delivery, observer)? {
        Publication::Synced => Ok(()),
        Publication::DurabilityUnconfirmed => Err(Error::ZipPublishedNotSynced),
    }
}

/// Stream 1–1024 explicit regular files into a flat AES-256 AE-2 ZIP. Accepts
/// distinct portable ASCII basenames (case insensitive, at most 100 bytes);
/// symlinks are refused. Publishes a new directory containing `archive.zip`
/// and, in recipient mode, `password.age`, without replacing an existing path.
///
/// Use stable trusted inputs and a private parent under verified local ancestry.
/// Both [`Publication`] states are committed; if durability is unconfirmed,
/// verify the requested output and do not retry. An error means this call did
/// not publish. [`Error::ArchiveCleanup`] means private staging may remain;
/// check the original output parent after the job ends. A crash can also leave
/// staging. ZIP metadata is visible and not authenticated by the ZIP itself.
/// No extraction is provided.
///
/// ```
/// use std::{path::{Path, PathBuf}, io::Write};
/// use vaelcrypt_core::{Error, Publication, Recipient, ZipPasswordDelivery, create_encrypted_zip_report};
///
/// fn export(inputs: &[PathBuf], output: &Path, recipients: &[Recipient]) -> vaelcrypt_core::Result<()> {
///     match create_encrypted_zip_report(inputs, output, ZipPasswordDelivery::Recipients(recipients)) {
///         Ok(Publication::Synced) => Ok(()),
///         Ok(Publication::DurabilityUnconfirmed) => {
///             let _ = writeln!(std::io::stderr().lock(), "ZIP bundle published. Verify it; do not retry.");
///             Ok(())
///         }
///         Err(error @ Error::ArchiveCleanup { .. }) => {
///             // Report possible private residue at the original output parent.
///             Err(error)
///         }
///         Err(error) => Err(error), // This call did not publish.
///     }
/// }
/// ```
pub fn create_encrypted_zip_report(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
) -> Result<Publication> {
    create_encrypted_zip_report_with_progress(inputs, destination, delivery, None)
}

/// Like [`create_encrypted_zip_report`], optionally reporting phases and
/// cumulative member bytes read. The synchronous observer never receives the
/// password. Disabled backends and non-Linux plaintext delivery are refused
/// before validation, progress, or delivery callbacks.
pub fn create_encrypted_zip_report_with_progress(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<Publication> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        if !cfg!(target_os = "linux")
            && matches!(delivery, ZipPasswordDelivery::PlaintextHandoff(_))
        {
            return Err(crate::Error::ZipUnsupported);
        }
        write::create(
            inputs,
            destination,
            delivery,
            &mut crate::progress::Progress::new(observer),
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
        let _ = (inputs, destination, delivery, observer);
        Err(crate::Error::ZipUnsupported)
    }
}
