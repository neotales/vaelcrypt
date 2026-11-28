//! Creation-only WinZip AES interoperability, independent of the native archive.

use crate::{ProgressEvent, Recipient, Result};
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
mod linux;

/// Delivery for an OS-generated ZIP password; the core does not save it as plaintext.
pub enum ZipPasswordDelivery<'a> {
    /// Normal mode: encrypt the password and whole-ZIP digest to 1–128 trusted age recipients.
    /// This binds ZIP bytes to the envelope, not to a sender.
    Recipients(&'a [Recipient]),
    /// Opt-in plaintext handoff to trusted caller code, invoked once after ZIP sync but before
    /// publication. A failed callback prevents publication; a successful callback does not
    /// guarantee publication. The caller must not log or persist the password.
    PlaintextHandoff(&'a mut dyn FnMut(&str) -> io::Result<()>),
}

/// Stream 1–1024 explicit regular files into a flat AES-256 AE-2 ZIP. Names must be
/// distinct portable ASCII basenames (case insensitive, at most 100 bytes); symlinks are
/// refused. Output is a new directory containing `archive.zip` and, in recipient mode,
/// `password.age`. Publication never overwrites. `Error::ZipPublishedNotSynced` means
/// both the completed ZIP and its selected delivery artifacts were already published.
///
/// Use stable trusted inputs and destination ancestry. Requires Linux with `openat2`,
/// `renameat2`, procfs, and a trusted local filesystem. The existing parent must be owned
/// by the effective user and not group/other writable. A crash or cleanup failure can
/// leave a private `.vaelcrypt-zip-*` staging directory. The ZIP exposes metadata, and
/// the archive itself does not authenticate that metadata. No extraction is provided.
pub fn create_encrypted_zip(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
) -> Result<()> {
    create_encrypted_zip_with_progress(inputs, destination, delivery, None)
}

/// Like [`create_encrypted_zip`], optionally reporting phases and cumulative
/// member bytes read. The synchronous observer never receives the password.
pub fn create_encrypted_zip_with_progress(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::create(
            inputs,
            destination,
            delivery,
            &mut crate::progress::Progress::new(observer),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (inputs, destination, delivery, observer);
        Err(crate::Error::ZipUnsupported)
    }
}
